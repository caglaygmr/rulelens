"""ANN: web log satırı → risk skoru (0 = normal, 1 = saldırı).

Model tüm log türleriyle eğitildi ama yalnızca web logları (Apache access/error)
için kullanılır: bağımsız testte sadece web logları genellendi (bkz. ``score``).

Akış:
  1. Veri toplanır (AIT + CAM-LDS) ve satırlar maskelenir (bkz. dataset.py).
  2. Senaryo bazında train / doğrulama / test bölmesi yapılır.
  3. Eğitimde her senaryodan benzersiz satırlar alınır (aynı dirb kalıbını
     binlerce kez göstermemek için).
  4. MLP eğitilir; doğrulama PR-AUC'si iyileşmeyi bırakınca durulur.
  5. Test, gerçek satır sayılarıyla (tekrarlar dahil) ölçülür. Ayrıca eğitimde
     birebir hiç görülmemiş satırlar için ayrı sonuç verilir.

Kullanım:
    uv run python -m rulelens.model          # eğit, test et, docs/ann-sonuclari.md yaz
"""

from __future__ import annotations

import gzip
import json
import pickle
import random
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import torch
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.metrics import average_precision_score, precision_recall_fscore_support, roc_auc_score
from torch import nn

from rulelens.dataset import AIT_TIMES, ROOT, iter_all, mask

CACHE = ROOT / "data" / "processed" / "samples.pkl.gz"
MODEL_DIR = ROOT / "models"
REPORT = ROOT / "docs" / "ann-sonuclari.md"

# Senaryo bazında bölme: test senaryoları eğitimde hiç görülmez.
TEST_GROUPS = {"ait:wilson", "ait:santos", "cam:3", "cam:7"}
VAL_GROUPS = {"ait:shaw", "cam:2"}

CAP_PER_BUCKET = 20_000     # eğitimde (senaryo, log türü, etiket) başına en fazla benzersiz satır
MAX_CHARS = 400
N_FEATURES = 2 ** 18
SEED = 7


@dataclass
class Config:
    hidden: int = 64
    hidden2: int = 32
    dropout: float = 0.2
    lr: float = 1e-3
    batch: int = 512
    epochs: int = 10
    patience: int = 2


# --- veri ----------------------------------------------------------------------

Key = tuple[str, str, int, str]   # (grup, log türü, etiket, maskelenmiş satır)


def collect(refresh: bool = False) -> Counter:
    """(grup, tür, etiket, maskelenmiş satır) → kaç kez görüldüğü. Önbelleğe yazılır."""
    if CACHE.exists() and not refresh:
        with gzip.open(CACHE, "rb") as f:
            return pickle.load(f)
    counts: Counter = Counter()
    for s in iter_all():
        counts[(s.group, s.kind, s.label, mask(s.text)[:MAX_CHARS])] += 1
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(CACHE, "wb") as f:
        pickle.dump(counts, f)
    return counts


def split(counts: Counter) -> tuple[list, list, list[tuple[Key, int]]]:
    rng = random.Random(SEED)
    buckets: dict[tuple, list[str]] = defaultdict(list)
    test: list[tuple[Key, int]] = []
    for key, n in counts.items():
        group, kind, label, text = key
        if group in TEST_GROUPS:
            test.append((key, n))
        else:
            buckets[(group in VAL_GROUPS, group, kind, label)].append(text)
    train, val = [], []
    for (is_val, group, kind, label), texts in sorted(buckets.items()):
        rng.shuffle(texts)
        chosen = [(t, label, kind) for t in texts[:CAP_PER_BUCKET]]
        (val if is_val else train).extend(chosen)
    rng.shuffle(train)
    return train, val, test


# --- model ---------------------------------------------------------------------

def make_vectorizer() -> HashingVectorizer:
    return HashingVectorizer(analyzer="char_wb", ngram_range=(3, 5), n_features=N_FEATURES,
                             alternate_sign=False, norm="l2", lowercase=True, dtype=np.float32)


class RiskANN(nn.Module):
    """Seyrek (hash'lenmiş n-gram) girdi → risk logiti.

    İlk katman bir EmbeddingBag: seyrek bir vektörü yoğun bir ağırlık matrisiyle
    çarpmanın bellek dostu yolu (sadece sıfır olmayan özellikler toplanır).
    """

    def __init__(self, cfg: Config):
        super().__init__()
        self.input = nn.EmbeddingBag(N_FEATURES, cfg.hidden, mode="sum")
        self.bias = nn.Parameter(torch.zeros(cfg.hidden))
        self.body = nn.Sequential(
            nn.ReLU(), nn.Dropout(cfg.dropout),
            nn.Linear(cfg.hidden, cfg.hidden2), nn.ReLU(), nn.Dropout(cfg.dropout),
            nn.Linear(cfg.hidden2, 1),
        )

    def forward(self, indices, offsets, weights):
        return self.body(self.input(indices, offsets, per_sample_weights=weights) + self.bias).squeeze(-1)


def _tensors(vec: HashingVectorizer, texts: list[str]):
    X = vec.transform(texts).tocsr()
    return (torch.from_numpy(X.indices.astype(np.int64)),
            torch.from_numpy(X.indptr[:-1].astype(np.int64)),
            torch.from_numpy(X.data))


@torch.no_grad()
def predict(model: RiskANN, vec: HashingVectorizer, texts: list[str], batch: int = 4096) -> np.ndarray:
    model.eval()
    out = []
    for i in range(0, len(texts), batch):
        out.append(torch.sigmoid(model(*_tensors(vec, texts[i:i + batch]))).numpy())
    return np.concatenate(out) if out else np.array([])


def train_model(train: list, val: list, cfg: Config, log=print) -> tuple[RiskANN, dict]:
    torch.manual_seed(SEED)
    vec = make_vectorizer()
    model = RiskANN(cfg)
    pos = sum(1 for _, y, _ in train if y)
    neg = len(train) - pos
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=torch.tensor(neg / max(pos, 1)))
    opt = torch.optim.Adam(model.parameters(), lr=cfg.lr)
    val_x, val_y = [t for t, _, _ in val], np.array([y for _, y, _ in val])

    best, best_state, bad, history = -1.0, None, 0, []
    for epoch in range(1, cfg.epochs + 1):
        model.train()
        random.Random(SEED + epoch).shuffle(train)
        total, started = 0.0, time.time()
        for i in range(0, len(train), cfg.batch):
            chunk = train[i:i + cfg.batch]
            y = torch.tensor([lab for _, lab, _ in chunk], dtype=torch.float32)
            loss = loss_fn(model(*_tensors(vec, [t for t, _, _ in chunk])), y)
            opt.zero_grad()
            loss.backward()
            opt.step()
            total += loss.item() * len(chunk)
        p = predict(model, vec, val_x)
        ap = average_precision_score(val_y, p)
        history.append({"epoch": epoch, "loss": total / len(train), "val_pr_auc": ap})
        log(f"  epoch {epoch}: kayıp {total / len(train):.4f} | doğrulama PR-AUC {ap:.4f} "
            f"({time.time() - started:.0f} sn)")
        if ap > best:
            best, bad = ap, 0
            best_state = {k: v.clone() for k, v in model.state_dict().items()}
        else:
            bad += 1
            if bad >= cfg.patience:
                log("  erken durdurma")
                break
    model.load_state_dict(best_state)

    # Eşik: doğrulamada F1'i en yüksek yapan değer
    p = predict(model, vec, val_x)
    grid = np.linspace(0.05, 0.95, 91)
    f1s = [precision_recall_fscore_support(val_y, p >= t, average="binary", zero_division=0)[2] for t in grid]
    threshold = float(grid[int(np.argmax(f1s))])
    return model, {"history": history, "threshold": threshold, "train_pos": pos, "train_neg": neg,
                   "val_size": len(val)}


def load_model() -> tuple[RiskANN, dict]:
    """Eğitilmiş modeli ve ayarlarını (eşik vb.) yükler."""
    meta = json.loads((MODEL_DIR / "ann.json").read_text(encoding="utf-8"))
    model = RiskANN(Config(**meta["config"]))
    model.load_state_dict(torch.load(MODEL_DIR / "ann.pt", weights_only=True))
    model.eval()
    return model, meta


# Modelin güvenilir olduğu log türleri. Bağımsız testte (AIT-LDS v1.1, not 05) web
# logları %99 yakalama ve sıfır yanlış alarmla genellendi; syslog ve auth.log
# genellenmedi. Bu yüzden model yalnızca web logları için kullanılır.
WEB_KINDS = ("access.log", "error.log")


def score(model: RiskANN, lines: list[str], kind: str) -> np.ndarray:
    """Web log satırlarının risk skorları (0 = normal, 1 = saldırı)."""
    if kind not in WEB_KINDS:
        raise ValueError(f"Model sadece web logları için doğrulandı ({', '.join(WEB_KINDS)}), '{kind}' değil.")
    return predict(model, make_vectorizer(), [mask(line)[:MAX_CHARS] for line in lines])


# --- değerlendirme -------------------------------------------------------------

def metrics(y: np.ndarray, p: np.ndarray, w: np.ndarray, threshold: float) -> dict:
    pred = p >= threshold
    tp = float(w[(pred == 1) & (y == 1)].sum())
    fp = float(w[(pred == 1) & (y == 0)].sum())
    fn = float(w[(pred == 0) & (y == 1)].sum())
    tn = float(w[(pred == 0) & (y == 0)].sum())
    out = {"n": float(w.sum()), "pos": tp + fn, "neg": fp + tn, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
           "precision": tp / (tp + fp) if tp + fp else float("nan"),
           "recall": tp / (tp + fn) if tp + fn else float("nan"),
           "fpr": fp / (fp + tn) if fp + tn else float("nan")}
    out["f1"] = (2 * out["precision"] * out["recall"] / (out["precision"] + out["recall"])
                 if tp else 0.0)
    if 0 < out["pos"] < out["n"]:
        out["roc_auc"] = roc_auc_score(y, p, sample_weight=w)
        out["pr_auc"] = average_precision_score(y, p, sample_weight=w)
    return out


def evaluate(model, test, train_texts: set[str], threshold: float) -> dict:
    vec = make_vectorizer()
    keys = [k for k, _ in test]
    p = predict(model, vec, [k[3] for k in keys])
    y = np.array([k[2] for k in keys])
    w = np.array([n for _, n in test], dtype=float)
    novel = np.array([k[3] not in train_texts for k in keys])
    kinds = np.array([k[1] for k in keys])
    datasets = np.array([k[0].split(":")[0] for k in keys])
    groups = np.array([k[0] for k in keys])

    res = {"all": metrics(y, p, w, threshold),
           "unique": metrics(y, p, np.ones_like(w), threshold),
           "novel": metrics(y[novel], p[novel], w[novel], threshold),
           "novel_share": float(w[novel].sum() / w.sum()),
           "by_kind": {}, "by_group": {}, "examples": {}}
    for kind in sorted(set(kinds)):
        m = kinds == kind
        res["by_kind"][kind] = metrics(y[m], p[m], w[m], threshold)
    for g in sorted(set(groups)):
        m = groups == g
        res["by_group"][g] = metrics(y[m], p[m], w[m], threshold)
    m = datasets == "ait"
    res["ait_only"] = metrics(y[m], p[m], w[m], threshold)

    # Örnekler: en emin yanlış alarmlar ve kaçırılan saldırılar
    order = np.argsort(-p)
    res["examples"]["fp"] = [(float(p[i]), keys[i][1], keys[i][3][:160]) for i in order if y[i] == 0][:8]
    res["examples"]["fn"] = [(float(p[i]), keys[i][1], keys[i][3][:160]) for i in order[::-1] if y[i] == 1][:8]
    return res


# --- rapor ---------------------------------------------------------------------

def _days(groups) -> float:
    total = 0.0
    for g in groups:
        if g.startswith("ait:"):
            from datetime import datetime
            s, e = (datetime.strptime(x, "%Y-%m-%d %H:%M") for x in AIT_TIMES[g[4:]][:2])
            total += (e - s).total_seconds() / 86400
    return total


def _row(name: str, m: dict) -> str:
    f = lambda v: "–" if v != v else f"{100 * v:.1f}"
    auc = f"{m['roc_auc']:.3f}" if "roc_auc" in m else "–"
    return (f"| {name} | {int(m['pos']):,} | {int(m['neg']):,} | {f(m['precision'])} | {f(m['recall'])} | "
            f"{f(m['f1'])} | {f(m['fpr'])} | {auc} |")


def render(info: dict, res: dict, data_stats: dict, cfg: Config) -> str:
    head = "| | Saldırı | Normal | Kesinlik % | Yakalama % | F1 % | Yanlış alarm oranı % | ROC-AUC |"
    sep = "|---|---|---|---|---|---|---|---|"
    a = res["all"]
    test_days = _days(g for g in TEST_GROUPS)
    fp_per_day = a["fp"] / test_days if test_days else float("nan")
    L = []
    w = L.append
    w("# ANN Sonuçları: Log Satırı → Risk Skoru")
    w("")
    w("> `uv run python -m rulelens.model` ile otomatik üretilir.")
    w("")
    w("## Özet")
    w("")
    w(f"Model, **eğitimde hiç görmediği 4 senaryoda** (AIT: wilson, santos; CAM-LDS: 3, 7) "
      f"saldırı satırlarının **%{100 * a['recall']:.1f}**'ini yakaladı; alarm verdiği satırların "
      f"**%{100 * a['precision']:.1f}**'i gerçekten saldırıydı (eşik {info['threshold']:.2f}). "
      f"Normal satırlarda yanlış alarm oranı %{100 * a['fpr']:.2f} "
      f"(test senaryolarının ~{test_days:.0f} günlük normal trafiğinde günde ~{fp_per_day:,.0f} yanlış alarm).")
    w("")
    w(f"Test satırlarının %{100 * (1 - res['novel_share']):.0f}'i maskelenmiş haliyle eğitimde birebir "
      f"görülmüştü (ör. aynı dirb kalıpları). **Eğitimde hiç görülmemiş satırlarda** sonuç: yakalama "
      f"%{100 * res['novel']['recall']:.1f}, kesinlik %{100 * res['novel']['precision']:.1f}.")
    w("")
    w("## Test sonuçları")
    w("")
    w(head)
    w(sep)
    w(_row("**Tüm test satırları**", a))
    w(_row("Benzersiz satırlar (her kalıp bir kez)", res["unique"]))
    w(_row("Eğitimde hiç görülmemiş satırlar", res["novel"]))
    w(_row("Sadece AIT (normal ve saldırı aynı ortamda)", res["ait_only"]))
    w("")
    w("### Log türüne göre")
    w("")
    w(head)
    w(sep)
    for kind, m in res["by_kind"].items():
        w(_row(f"`{kind}`", m))
    w("")
    w("### Test senaryosuna göre")
    w("")
    w(head)
    w(sep)
    for g, m in res["by_group"].items():
        w(_row(g, m))
    w("")
    w("## Veri ve bölme")
    w("")
    w("| Bölüm | Senaryolar | Satır |")
    w("|---|---|---|")
    w(f"| Eğitim | geri kalan AIT ve CAM-LDS senaryoları | {info['train_pos'] + info['train_neg']:,} benzersiz "
      f"({info['train_pos']:,} saldırı, {info['train_neg']:,} normal) |")
    w(f"| Doğrulama | {', '.join(sorted(VAL_GROUPS))} | {info['val_size']:,} benzersiz |")
    w(f"| Test | {', '.join(sorted(TEST_GROUPS))} | {int(a['n']):,} satır ({int(res['unique']['n']):,} benzersiz) |")
    w("")
    w("- **Senaryo bazında bölme:** Test senaryolarının hiçbir satırı eğitimde yok. Rastgele satır bölmesi, "
      "aynı saldırı oturumunu iki tarafa da koyup sonucu şişirirdi.")
    w(f"- **Tekrar azaltma:** Eğitimde her (senaryo, log türü, etiket) için en fazla {CAP_PER_BUCKET:,} benzersiz "
      "maskelenmiş satır. Testte ise gerçek satır sayıları (tekrarlar dahil) kullanıldı.")
    w("- **Maskeleme:** Zaman damgası, makine adı, IP, sayılar ve alan adları silindi; model ortamı değil "
      "davranışı öğrensin diye. IP adresi hiçbir şekilde kullanılmadı.")
    w("")
    w("Tüm veri (eğitim + doğrulama + test):")
    w("")
    w("| Log | Normal | Saldırı |")
    w("|---|---|---|")
    for kind, (n0, n1) in sorted(data_stats.items()):
        w(f"| `{kind}` | {n0:,} | {n1:,} |")
    w("")
    w("## Model")
    w("")
    w(f"- **Girdi:** maskelenmiş satırın 3–5 karakterlik parçaları (char n-gram), {N_FEATURES:,} boyuta hash'lenmiş.")
    w(f"- **Ağ:** {N_FEATURES:,} → {cfg.hidden} (ReLU, dropout {cfg.dropout}) → {cfg.hidden2} (ReLU) → 1 (sigmoid)")
    w(f"- **Eğitim:** Adam (lr {cfg.lr}), batch {cfg.batch}, sınıf dengesi için `pos_weight`, "
      f"doğrulama PR-AUC'sine göre erken durdurma.")
    w("")
    w("| Epoch | Kayıp | Doğrulama PR-AUC |")
    w("|---|---|---|")
    for h in info["history"]:
        w(f"| {h['epoch']} | {h['loss']:.4f} | {h['val_pr_auc']:.4f} |")
    w("")
    w("## Hatalardan örnekler")
    w("")
    w("**En emin yanlış alarmlar** (normal satır, yüksek risk):")
    w("")
    for prob, kind, text in res["examples"]["fp"]:
        w(f"- `{prob:.2f}` {kind}: `{text}`")
    w("")
    w("**En emin kaçırılan saldırılar** (saldırı satırı, düşük risk):")
    w("")
    for prob, kind, text in res["examples"]["fn"]:
        w(f"- `{prob:.2f}` {kind}: `{text}`")
    w("")
    w("## Sınırlamalar")
    w("")
    w("- **syslog'da normal ve saldırı farklı veri setlerinden geliyor** (normal: AIT, saldırı: CAM-LDS). "
      "Maskelemeye rağmen model kısmen \"hangi ortam\" farkını öğrenmiş olabilir. \"Sadece AIT\" satırı, "
      "normal ve saldırının aynı ortamda olduğu durumdaki başarıyı gösterir.")
    w("- `error.log` için normal veri çok az (birkaç yüz satır, ~30 kalıp).")
    w("- Normal trafik simülasyon; gerçek bir ortamda yanlış alarm oranı farklı olacaktır. RuleLens'in "
      "hedefi modeli kullanıcının kendi normal loglarıyla ince ayar yapılabilir kılmak.")
    w("- CAM-LDS etiketleri adım bazında: bir adımın tüm satırları \"saldırı\" sayıldı. Bu satırların "
      "bir kısmı aslında o sırada çalışan normal sistem işleri olabilir.")
    w("")
    return "\n".join(L)


def main() -> None:
    t0 = time.time()
    print("Veri toplanıyor (ilk seferde birkaç dakika, sonra önbellekten)...", flush=True)
    counts = collect()
    data_stats: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for (g, kind, label, _), n in counts.items():
        data_stats[kind][label] += n
    train, val, test = split(counts)
    print(f"  eğitim {len(train):,} | doğrulama {len(val):,} | test {sum(n for _, n in test):,} satır "
          f"({len(test):,} benzersiz) [{time.time() - t0:.0f} sn]", flush=True)

    cfg = Config()
    model, info = train_model(train, val, cfg, log=lambda m: print(m, flush=True))
    train_texts = {k[3] for k in counts if k[0] not in TEST_GROUPS}
    res = evaluate(model, test, train_texts, info["threshold"])

    MODEL_DIR.mkdir(exist_ok=True)
    torch.save(model.state_dict(), MODEL_DIR / "ann.pt")
    (MODEL_DIR / "ann.json").write_text(json.dumps(
        {"threshold": info["threshold"], "n_features": N_FEATURES, "max_chars": MAX_CHARS,
         "config": cfg.__dict__, "test_groups": sorted(TEST_GROUPS), "val_groups": sorted(VAL_GROUPS)},
        indent=2), encoding="utf-8")
    REPORT.write_text(render(info, res, dict(data_stats), cfg), encoding="utf-8")
    a = res["all"]
    print(f"\nTEST: kesinlik {a['precision']:.3f} | yakalama {a['recall']:.3f} | F1 {a['f1']:.3f} | "
          f"yanlış alarm oranı {a['fpr']:.4f} | ROC-AUC {a.get('roc_auc', float('nan')):.3f}")
    print(f"→ {REPORT.relative_to(ROOT)}, {(MODEL_DIR / 'ann.pt').relative_to(ROOT)} [{time.time() - t0:.0f} sn]")


if __name__ == "__main__":
    main()
