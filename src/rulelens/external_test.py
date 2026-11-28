"""Bağımsız test: eğitilmiş ANN'i AIT-LDS v1.1'de (hiç görmediği ortam) dener.

Model yeniden eğitilmez, eşik değiştirilmez. Bu veri setinin etiket biçimi:
her log satırına karşılık bir CSV satırı, "zaman_etiketi,satır_etiketi".
  - satır_etiketi != "0"           → saldırı satırı
  - iki etiket de "0"              → normal
  - zaman etiketi var, satır "0"   → saldırı sırasında yazılmış ama saldırıya ait değil;
                                     ayrı raporlanır (belirsiz)

Kullanım:
    uv run python scripts/download_ait_v1.py
    uv run python -m rulelens.external_test     # docs/ann-bagimsiz-test.md yazar
"""

from __future__ import annotations

import gzip
import pickle
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

from rulelens.data import iter_lines
from rulelens.dataset import ROOT, log_kind, mask
from rulelens.model import CACHE, MAX_CHARS, TEST_GROUPS, load_model, make_vectorizer, metrics, predict

DATA = ROOT / "data" / "raw" / "ait_v1"
REPORT = ROOT / "docs" / "ann-bagimsiz-test.md"


def load_samples() -> tuple[Counter, Counter]:
    """(host, tür, etiket, saldırı adı, maskelenmiş) → sayı; ve belirsiz satırlar."""
    samples, ambiguous = Counter(), Counter()
    for log in sorted((DATA / "data").rglob("*.gz")):
        kind = log_kind(log)
        if kind is None:
            continue
        rel = log.relative_to(DATA / "data")
        host = rel.parts[0]
        labels = iter_lines(DATA / "labels" / rel)
        for line, lab in zip(iter_lines(log), labels):
            time_label, _, line_label = lab.partition(",")
            text = mask(line)[:MAX_CHARS]
            if line_label.strip() not in ("", "0"):
                samples[(host, kind, 1, line_label.strip(), text)] += 1
            elif time_label.strip() == "0":
                samples[(host, kind, 0, "", text)] += 1
            else:
                ambiguous[(kind, time_label.strip(), text)] += 1
    return samples, ambiguous


def main() -> None:
    model, meta = load_model()
    threshold = meta["threshold"]
    vec = make_vectorizer()
    samples, ambiguous = load_samples()

    with gzip.open(CACHE, "rb") as f:
        train_texts = {k[3] for k in pickle.load(f) if k[0] not in TEST_GROUPS}

    keys = list(samples)
    p = predict(model, vec, [k[4] for k in keys])
    y = np.array([k[2] for k in keys])
    w = np.array([samples[k] for k in keys], dtype=float)
    kinds = np.array([k[1] for k in keys])
    attacks = np.array([k[3] for k in keys])
    seen = np.array([k[4] in train_texts for k in keys])

    overall = metrics(y, p, w, threshold)
    unique = metrics(y, p, np.ones_like(w), threshold)
    by_kind = {k: metrics(y[kinds == k], p[kinds == k], w[kinds == k], threshold) for k in sorted(set(kinds))}

    # Saldırı türü başına yakalama
    per_attack = defaultdict(lambda: [0.0, 0.0])
    for i in np.where(y == 1)[0]:
        per_attack[attacks[i]][0] += w[i]
        per_attack[attacks[i]][1] += w[i] * (p[i] >= threshold)

    amb_keys = list(ambiguous)
    amb_p = predict(model, vec, [k[2] for k in amb_keys]) if amb_keys else np.array([])
    amb_w = np.array([ambiguous[k] for k in amb_keys], dtype=float)
    amb_flag = float((amb_w * (amb_p >= threshold)).sum() / amb_w.sum()) if amb_keys else float("nan")

    order = np.argsort(-p)
    fps = [(float(p[i]), keys[i][1], keys[i][4][:150]) for i in order if y[i] == 0][:8]
    fns = [(float(p[i]), keys[i][1], keys[i][3], keys[i][4][:150]) for i in order[::-1] if y[i] == 1][:10]

    f = lambda v: "–" if v != v else f"{100 * v:.1f}"
    row = lambda name, m: (f"| {name} | {int(m['pos']):,} | {int(m['neg']):,} | {f(m['precision'])} | "
                           f"{f(m['recall'])} | {f(m['f1'])} | {f(m['fpr'])} | "
                           f"{m['roc_auc']:.3f} |" if "roc_auc" in m else f"| {name} | {int(m['pos']):,} | "
                           f"{int(m['neg']):,} | {f(m['precision'])} | {f(m['recall'])} | {f(m['f1'])} | "
                           f"{f(m['fpr'])} | – |")
    head = "| | Saldırı | Normal | Kesinlik % | Yakalama % | F1 % | Yanlış alarm oranı % | ROC-AUC |"
    sep = "|---|---|---|---|---|---|---|---|"
    days = 6 * 4  # 4 sunucu × 6 günlük simülasyon

    L = []
    w_ = L.append
    w_("# ANN Bağımsız Test: Hiç Görmediği Bir Ortam (AIT-LDS v1.1)")
    w_("")
    w_("> `uv run python -m rulelens.external_test` ile üretilir. Model bu veriyle **yeniden eğitilmedi**, "
       f"eşik değiştirilmedi (eşik {threshold:.2f}).")
    w_("")
    w_("## Neden bu test?")
    w_("")
    w_("Önceki test senaryoları eğitimle aynı laboratuvardan geliyordu. Bu veri seti farklı bir ortam: "
       "**Horde Webmail ve OkayCMS** (eğitimde WordPress), **Debian 9**, 2020 yılı. Saldırıların çoğu da "
       "eğitimde yok: **nikto**, **hydra** brute force, **smtp-user-enum**, Horde exploit "
       "(CVE-2019-9858), Exim yetki yükseltme (CVE-2019-10149), çerezle webshell (CVE-2019-16885).")
    w_("")
    w_("## Sonuç")
    w_("")
    w_(head)
    w_(sep)
    w_(row("**Tüm satırlar**", overall))
    w_(row("Benzersiz satırlar", unique))
    for k, m in by_kind.items():
        w_(row(f"`{k}`", m))
    w_("")
    w_(f"- Normal trafikte yanlış alarm: **{int(overall['fp']):,} satır** "
       f"(4 sunucu × 6 gün ≈ günde {overall['fp'] / days:,.0f} yanlış alarm).")
    w_(f"- Test satırlarının %{100 * float(w[seen].sum() / w.sum()):.0f}'i maskelenmiş haliyle eğitimde de görülmüş "
       "(çoğu ortak syslog/sistem satırı).")
    w_(f"- Saldırı sırasında yazılmış ama saldırıya ait olmayan {int(amb_w.sum()):,} belirsiz satırın "
       f"%{f(amb_flag)}'ine alarm verildi (değerlendirmeye katılmadı).")
    w_("")
    w_("## Saldırı türüne göre yakalama")
    w_("")
    w_("| Saldırı (etiket) | Satır | Yakalanan | Oran |")
    w_("|---|---|---|---|")
    for name, (tot, hit) in sorted(per_attack.items(), key=lambda x: -x[1][0]):
        w_(f"| `{name}` | {int(tot):,} | {int(hit):,} | %{100 * hit / tot:.0f} |")
    w_("")
    w_("## Örnekler")
    w_("")
    w_("**En emin yanlış alarmlar:**")
    w_("")
    for prob, kind, text in fps:
        w_(f"- `{prob:.2f}` {kind}: `{text}`")
    w_("")
    w_("**Kaçırılan saldırılar:**")
    w_("")
    for prob, kind, att, text in fns:
        w_(f"- `{prob:.2f}` {kind} [{att}]: `{text}`")
    w_("")
    REPORT.write_text("\n".join(L), encoding="utf-8")

    print(f"TÜM: kesinlik {overall['precision']:.3f} | yakalama {overall['recall']:.3f} | "
          f"F1 {overall['f1']:.3f} | yanlış alarm oranı {overall['fpr']:.4f} | ROC-AUC {overall.get('roc_auc', float('nan')):.3f}")
    for k, m in by_kind.items():
        print(f"  {k:11} saldırı {int(m['pos']):>6,} normal {int(m['neg']):>8,} | kesinlik {m['precision']:.3f} "
              f"yakalama {m['recall']:.3f} FPR {m['fpr']:.4f}")
    for name, (tot, hit) in sorted(per_attack.items(), key=lambda x: -x[1][0]):
        print(f"  saldırı {name:14} {int(hit):>6,}/{int(tot):<6,} = {hit / tot:.0%}")
    print(f"→ {REPORT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
