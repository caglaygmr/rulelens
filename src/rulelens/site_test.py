"""Siteye özel eğitim deneyi: ANN, korunacak sitenin kendi normal trafiğiyle eğitilirse çalışır mı?

Her AIT-LDS v1.1 web sunucusu için ayrı bir model:
  eğitim  = genel saldırı örnekleri (AIT v2 + CAM-LDS, eğitim senaryoları)
            + genel normal trafik
            + O SİTENİN ilk 3 günlük normal trafiği (29 Şub – 2 Mar 2020)
  test    = aynı sitenin 3–6 Mart trafiği (saldırı 4 Mart'ta; model o siteye
            yapılan hiçbir saldırıyı görmedi)

Başarı ölçütleri (önceden belirlendi):
  - test günlerinde normal trafikte yanlış alarm oranı < %0,5
  - saldırı satırlarının çoğunluğu (> %50) yakalanmalı

Kullanım:
    uv run python -m rulelens.site_test     # docs/ann-siteye-ozel.md yazar
"""

from __future__ import annotations

import random
from collections import Counter, defaultdict
from datetime import datetime, timezone

import numpy as np

from rulelens.data import iter_lines
from rulelens.dataset import ROOT, log_kind, mask
from rulelens.model import (MAX_CHARS, SEED, TEST_GROUPS, VAL_GROUPS, Config, collect, make_vectorizer,
                            metrics, predict, split, train_model)

V1 = ROOT / "data" / "raw" / "ait_v1"
REPORT = ROOT / "docs" / "ann-siteye-ozel.md"
CUTOFF = datetime(2020, 3, 3, tzinfo=timezone.utc)
WEB = ("access.log", "error.log")
MAX_FPR = 0.005
MIN_RECALL = 0.5


def site_lines(host: str):
    """(zaman, maskelenmiş satır, etiket, saldırı adı, tür) — belirsiz satırlar hariç."""
    for log in sorted((V1 / "data" / host).rglob("*.gz")):
        kind = log_kind(log)
        if kind not in WEB:
            continue
        rel = log.relative_to(V1 / "data")
        for line, lab in zip(iter_lines(log), iter_lines(V1 / "labels" / rel)):
            tl, _, ll = (x.strip() for x in lab.partition(","))
            if ll not in ("", "0"):
                label, name = 1, ll
            elif tl == "0":
                label, name = 0, ""
            else:
                continue
            t = _time(line)
            if t is not None:
                yield t, mask(line)[:MAX_CHARS], label, name, kind


def _time(line: str):
    try:
        if "[" in line and "/" in line.split("[", 1)[1][:7]:
            raw = line.split("[", 1)[1].split("]", 1)[0]
            return datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z")
        raw = line[1:].split("]", 1)[0]          # error.log: [Mon Mar 02 10:00:00.123 2020]
        return datetime.strptime(raw.split(".")[0] + " " + raw.split()[-1], "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
    except (ValueError, IndexError):
        return None


def main() -> None:
    counts = collect()
    general_train, general_val, _ = split(counts)
    general_train = [x for x in general_train if x[2] in WEB]
    general_val = [x for x in general_val if x[2] in WEB]
    hosts = sorted(p.name for p in (V1 / "data").iterdir())
    rng = random.Random(SEED)
    results = {}

    for host in hosts:
        lines = list(site_lines(host))
        before = [x for x in lines if x[0] < CUTOFF]
        after = [x for x in lines if x[0] >= CUTOFF]
        site_normal = sorted({(x[1], 0, x[4]) for x in before if x[2] == 0})
        rng.shuffle(site_normal)
        n_val = max(len(site_normal) // 10, 1)
        train = general_train + site_normal[n_val:]
        val = general_val + site_normal[:n_val]
        print(f"== {host}: siteye özel normal {len(site_normal):,} benzersiz satır | test {len(after):,} satır",
              flush=True)
        model, info = train_model(list(train), val, Config(), log=lambda m: None)

        test = Counter((x[1], x[2], x[3], x[4]) for x in after)
        keys = list(test)
        p = predict(model, make_vectorizer(), [k[0] for k in keys])
        y = np.array([k[1] for k in keys])
        w = np.array([test[k] for k in keys], dtype=float)
        m = metrics(y, p, w, info["threshold"])
        per_attack = defaultdict(lambda: [0.0, 0.0])
        for i in np.where(y == 1)[0]:
            per_attack[keys[i][2]][0] += w[i]
            per_attack[keys[i][2]][1] += w[i] * (p[i] >= info["threshold"])
        fps = Counter()
        for i in np.where((y == 0) & (p >= info["threshold"]))[0]:
            fps[keys[i][0][:110]] += w[i]
        results[host] = (m, dict(per_attack), fps.most_common(5), info["threshold"])
        print(f"   kesinlik {m['precision']:.3f} | yakalama {m['recall']:.3f} | yanlış alarm oranı {m['fpr']:.4f} "
              f"| yanlış alarm {int(m['fp']):,}", flush=True)

    # Rapor
    tot = {k: sum(r[0][k] for r in results.values()) for k in ("tp", "fp", "fn", "tn")}
    recall = tot["tp"] / (tot["tp"] + tot["fn"])
    precision = tot["tp"] / (tot["tp"] + tot["fp"]) if tot["tp"] + tot["fp"] else 0
    fpr = tot["fp"] / (tot["fp"] + tot["tn"])
    ok = fpr < MAX_FPR and recall > MIN_RECALL
    L = ["# ANN: Siteye Özel Eğitim Deneyi", "",
         "> `uv run python -m rulelens.site_test` ile üretilir.", "",
         "## Soru", "",
         "Genel model, tanımadığı sitelerin sıradan sayfalarına alarm veriyordu (not 05). Model, korunacak "
         "sitenin **kendi** birkaç günlük normal trafiğiyle eğitilirse o sitede çalışır mı?", "",
         "## Kurgu", "",
         "AIT-LDS v1.1'deki 4 web sunucusunun her biri için ayrı model. Eğitim: genel saldırı ve normal "
         "örnekler (AIT v2, CAM-LDS) + **o sitenin 29 Şubat – 2 Mart normal trafiği**. Test: aynı sitenin "
         "**3–6 Mart** trafiği. Saldırılar 4 Mart'ta; model o siteye yapılan hiçbir saldırıyı görmedi, saldırı "
         "araçlarının çoğu (nikto, Horde/Exim exploit'leri) eğitimde yok.", "",
         f"Başarı ölçütleri (deneyden önce belirlendi): yanlış alarm oranı < %{100 * MAX_FPR:.1f} ve "
         f"saldırı satırlarının > %{100 * MIN_RECALL:.0f}'i yakalanmalı.", "",
         "## Sonuç: " + ("✅ ölçütler karşılandı" if ok else "❌ ölçütler karşılanmadı"), "",
         "| Sunucu | Saldırı | Normal | Yakalama % | Kesinlik % | Yanlış alarm oranı % | Yanlış alarm (satır) |",
         "|---|---|---|---|---|---|---|"]
    for host, (m, _, _, _) in results.items():
        L.append(f"| {host} | {int(m['pos']):,} | {int(m['neg']):,} | {100 * m['recall']:.1f} | "
                 f"{100 * m['precision']:.1f} | {100 * m['fpr']:.2f} | {int(m['fp']):,} |")
    L.append(f"| **Toplam** | {int(tot['tp'] + tot['fn']):,} | {int(tot['fp'] + tot['tn']):,} | **{100 * recall:.1f}** | "
             f"**{100 * precision:.1f}** | **{100 * fpr:.2f}** | {int(tot['fp']):,} |")
    L += ["", "## Saldırı türüne göre yakalama (4 sunucu toplamı)", "", "| Saldırı | Satır | Yakalanan |", "|---|---|---|"]
    agg = defaultdict(lambda: [0.0, 0.0])
    for _, (_, pa, _, _) in results.items():
        for k, (a, b) in pa.items():
            agg[k][0] += a
            agg[k][1] += b
    for k, (a, b) in sorted(agg.items(), key=lambda x: -x[1][0]):
        L.append(f"| `{k}` | {int(a):,} | {int(b):,} (%{100 * b / a:.0f}) |")
    L += ["", "## En sık yanlış alarmlar", ""]
    for host, (_, _, fps, _) in results.items():
        for text, n in fps[:3]:
            L.append(f"- {host}: `{text}` ({int(n)} kez)")
    L.append("")
    REPORT.write_text("\n".join(L), encoding="utf-8")
    print(f"\nTOPLAM: yakalama {recall:.3f} | kesinlik {precision:.3f} | yanlış alarm oranı {fpr:.4f} → "
          f"{'BAŞARILI' if ok else 'BAŞARISIZ'}\n→ {REPORT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
