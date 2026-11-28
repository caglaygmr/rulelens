"""Kural yazıcı: ANN'in riskli bulduğu ama Wazuh'un alarm vermediği web isteklerine kural önerir.

İki tür kural üretilir:

* **Tek istek kuralları:** Karar ağacı, açıkları (ANN riskli + Wazuh sessiz)
  ANN'in normal bulduğu isteklerden ayıran koşulları öğrenir (URL'de geçen
  parçalar, metot, durum kodu). Her koşul bir Wazuh kuralına çevrilir.
* **Korelasyon kuralı:** Bazı saldırılar tek istekte görünmez, hacimde görünür.
  Örneğin her isteği giriş sayfasına yönlendiren (302) bir uygulamaya yapılan
  tarama, Wazuh'un "çok sayıda 400 hatası" kuralına (31151) hiç takılmaz.
  Kural: aynı IP'den T saniyede N'den fazla FARKLI URL'ye 3xx yanıtı.
  N, eğitimdeki normal trafikten öğrenilir.

Kurallar eğitim senaryolarından üretilir; test senaryolarında ve bağımsız veride
(AIT-LDS v1.1) gerçek etiketlerle, zaman sırasıyla motorda doğrulanır.

Kullanım:
    uv run python -m rulelens.rulegen
"""

from __future__ import annotations

import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from xml.sax.saxutils import escape

import numpy as np
from sklearn.tree import DecisionTreeClassifier

from rulelens.data import iter_lines
from rulelens.dataset import AIT_TIMES, ROOT, iter_all, log_kind, mask
from rulelens.engine.decoders import DecoderSet
from rulelens.engine.engine import RuleEngine
from rulelens.model import MAX_CHARS, TEST_GROUPS, load_model, make_vectorizer, predict
from rulelens.rules.parser import load_rules, parse_rule_file

RULES_DIR = ROOT / "data" / "raw" / "rules"
DECODERS_DIR = ROOT / "data" / "raw" / "decoders"
AIT_V1 = ROOT / "data" / "raw" / "ait_v1"
OUTPUT = ROOT / "rules" / "rulelens_web_rules.xml"
REPORT = ROOT / "docs" / "kural-onerileri.md"

FIRST_ID = 100100
RULE_LEVEL = 10
# Tek istek kuralları
MIN_TOKEN_SUPPORT = 5      # bir URL parçası en az bu kadar açık kalıbında geçmeli
MIN_TOKEN_ENVS = 2         # ... ve en az bu kadar farklı ortamın açıklarında (siteye özgü olmasın)
MAX_TOKEN_LEN = 15         # uzun rastgele parçalar (base64 vb.) kurala dönüşmesin
MAX_DEPTH = 6
MIN_LEAF = 5
MIN_PRECISION = 0.99       # eğitimde (gerçek etiketlerle) en az bu kesinlik
MIN_NEW = 5                # eğitimde Wazuh'un kaçırdığı en az bu kadar saldırı satırını yakalamalı
# Korelasyon kuralı
TIMEFRAME = 60             # saniye
RATE_MARGIN = 2.0          # eşik = eğitimdeki normal maksimum × bu katsayı
IGNORE = 60                # alarmdan sonra bu kadar saniye aynı kural susar
ENGINE_FREQ_OFFSET = 2     # Wazuh, frequency'den 2 fazla olayda tetiklenir (not 04)
V1_DAYS = 4 * 6            # AIT-LDS v1.1: 4 sunucu × 6 gün

_ACCESS = re.compile(r'^(?:\S+:\d+ )?(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)(?: [^"]*)?" (\d{3}) ')


def _ts(raw: str) -> float:
    return datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z").timestamp()


# --- veri ---------------------------------------------------------------------

def iter_web(splits=("train", "test", "v1")):
    """(bölüm, grup, ham satır, etiket) — sadece web erişim logları."""
    for s in iter_all(kinds=("access.log",)):
        split = "test" if s.group in TEST_GROUPS else "train"
        if split in splits:
            yield split, s.group, s.text, s.label
    if "v1" not in splits:
        return
    for log in sorted((AIT_V1 / "data").rglob("*.gz")):
        if log_kind(log) != "access.log":
            continue
        rel = log.relative_to(AIT_V1 / "data")
        for line, lab in zip(iter_lines(log), iter_lines(AIT_V1 / "labels" / rel)):
            time_label, _, line_label = lab.partition(",")
            if line_label.strip() not in ("", "0"):
                yield "v1", f"v1:{rel.parts[0]}", line, 1
            elif time_label.strip() == "0":
                yield "v1", f"v1:{rel.parts[0]}", line, 0


@dataclass
class Request:
    """Benzersiz bir web isteği kalıbı ve kaç kez görüldüğü."""
    raw: str
    method: str
    url: str
    status: str
    counts: Counter = field(default_factory=Counter)   # (bölüm, etiket) → sayı
    envs: set = field(default_factory=set)             # hangi veri setlerinde görüldü (ait/cam/v1)
    risk: float = 0.0
    wazuh_level: int = 0


def collect_requests() -> dict[str, Request]:
    store: dict[str, Request] = {}
    for split, group, line, label in iter_web():
        m = _ACCESS.match(line)
        if not m:
            continue
        key = mask(line)[:MAX_CHARS]
        req = store.get(key)
        if req is None:
            req = store[key] = Request(line, m[3], m[4], m[5])
        req.counts[(split, label)] += 1
        req.envs.add(group.split(":")[0])
    return store


def score_and_match(store: dict[str, Request], log) -> float:
    model, meta = load_model()
    keys = list(store)
    for k, r in zip(keys, predict(model, make_vectorizer(), keys)):
        store[k].risk = float(r)
    engine = RuleEngine.from_dirs(RULES_DIR, DECODERS_DIR)
    for req in store.values():
        res = engine.evaluate(req.raw)
        req.wazuh_level = res.level if res.alerted else 0
    log(f"  {len(store):,} benzersiz istek ANN ile puanlandı ve motordan geçirildi")
    return float(meta["threshold"])


# --- 1. tek istek kuralları (karar ağacı) ------------------------------------------

_WORD = re.compile(r"[a-z0-9_\-]{3,}")
_SPECIAL = re.compile(r"[^a-z0-9_\-]{1,4}")


def url_tokens(url: str) -> set[str]:
    """URL'nin içinde birebir geçen, kurala dönüştürülebilir parçaları."""
    low = url.lower()
    toks = set(_WORD.findall(low)) | {t for t in _SPECIAL.findall(low) if t not in ("/", ".", "?", "=", "&")}
    toks |= {"." + e for e in re.findall(r"\.([a-z0-9]{1,5})(?=$|[?/])", low)}
    return toks


@dataclass
class Condition:
    kind: str       # "url" (URL'de geçer), "method", "status" (ilk hane)
    value: str
    present: bool

    def text(self) -> str:
        what = {"url": f"URL'de `{self.value}`", "method": f"metot {self.value}",
                "status": f"durum {self.value}xx"}[self.kind]
        return what if self.present else f"{what} değil"


def learn_conditions(store: dict[str, Request], threshold: float) -> list[list[Condition]]:
    train = [r for r in store.values() if r.counts[("train", 0)] or r.counts[("train", 1)]]
    gaps = [r for r in train if r.risk >= threshold and not r.wazuh_level]
    normal = [r for r in train if r.risk < threshold]
    support = Counter(t for r in gaps for t in url_tokens(r.url))
    envs: dict[str, set] = defaultdict(set)
    for r in gaps:
        for t in url_tokens(r.url):
            envs[t] |= r.envs
    vocab = sorted(f"url:{t}" for t, n in support.items()
                   if n >= MIN_TOKEN_SUPPORT and len(envs[t]) >= MIN_TOKEN_ENVS and len(t) <= MAX_TOKEN_LEN)
    vocab += sorted({f"method:{r.method.upper()}" for r in gaps} | {f"status:{r.status[0]}" for r in gaps})
    index = {f: i for i, f in enumerate(vocab)}
    reqs = gaps + normal
    X = np.zeros((len(reqs), len(vocab)), dtype=np.uint8)
    for row, req in enumerate(reqs):
        feats = {f"url:{t}" for t in url_tokens(req.url)} | {f"method:{req.method.upper()}",
                                                              f"status:{req.status[0]}"}
        for f in feats & index.keys():
            X[row, index[f]] = 1
    y = np.array([1] * len(gaps) + [0] * len(normal))
    tree = DecisionTreeClassifier(max_depth=MAX_DEPTH, min_samples_leaf=MIN_LEAF,
                                  class_weight="balanced", random_state=7).fit(X, y)
    out, t = [], tree.tree_

    def walk(node: int, path: list[Condition]) -> None:
        if t.children_left[node] == -1:
            if t.value[node][0].argmax() == 1 and any(c.present for c in path):
                out.append(path)
            return
        kind, _, value = vocab[t.feature[node]].partition(":")
        walk(t.children_left[node], path + [Condition(kind, value, False)])
        walk(t.children_right[node], path + [Condition(kind, value, True)])

    walk(0, [])
    return out


def _pcre_literal(text: str) -> str:
    return re.sub(r"([^A-Za-z0-9_])", r"\\\1", text)


def request_rule_xml(rule_id: int, conds: list[Condition]) -> str:
    present = [c.value for c in conds if c.kind == "url" and c.present]
    absent = [c.value for c in conds if c.kind == "url" and not c.present]
    lines = [f'  <rule id="{rule_id}" level="{RULE_LEVEL}">', "    <if_sid>31100</if_sid>"]
    if present or absent:
        pattern = "(?i)^" + "".join(f"(?=.*{_pcre_literal(v)})" for v in present) \
                  + "".join(f"(?!.*{_pcre_literal(v)})" for v in absent)
        lines.append(f'    <url type="pcre2">{escape(pattern)}</url>')
    for c in conds:
        neg = "" if c.present else ' negate="yes"'
        if c.kind == "method":
            lines.append(f"    <protocol{neg}>^{escape(c.value)}$</protocol>")
        elif c.kind == "status":
            lines.append(f"    <id{neg}>^{c.value}</id>")
    desc = "RuleLens: riskli web isteği (" + ", ".join(c.text().replace("`", "'") for c in conds) + ")"
    lines += [f"    <description>{escape(desc)}</description>", "    <group>rulelens,attack,</group>",
              "  </rule>"]
    return "\n".join(lines)


# --- 2. korelasyon kuralı -------------------------------------------------------

def redirect_rate_profile(splits=("train",), labels=(0,)) -> np.ndarray:
    """Her 3xx isteği için: aynı IP'den son TIMEFRAME saniyede kaç FARKLI URL'ye 3xx gelmiş.

    Olaylar IP başına zamana göre sıralanır (aynı IP birden çok log dosyasında
    geçebilir; Wazuh hepsini tek merkezde, zaman sırasıyla işler).
    """
    events: dict[tuple, list] = defaultdict(list)
    for split, group, line, label in iter_web(splits):
        m = _ACCESS.match(line)
        if m and label in labels and m[5][0] == "3":
            events[(group, m[1])].append((_ts(m[2]), m[4]))
    out = []
    for items in events.values():
        items.sort()
        lo = 0
        for i, (t, url) in enumerate(items):
            while items[lo][0] < t - TIMEFRAME:
                lo += 1
            out.append(sum(1 for _, u in items[max(lo, i - 2000):i] if u != url))
    return np.array(out)


def correlation_rules_xml(base_id: int, threshold: int) -> str:
    frequency = max(threshold - ENGINE_FREQ_OFFSET, 2)
    return f"""  <!-- Taban kural: 3xx yanıtları. Level 1: alarm üretmez ve kardeşleri arasında
       en son denenir, böylece mevcut kuralların (ör. SQL injection) yerini almaz. -->
  <rule id="{base_id}" level="1">
    <if_sid>31100</if_sid>
    <id>^3</id>
    <description>RuleLens: web isteği yönlendirildi (3xx).</description>
    <group>rulelens,</group>
  </rule>

  <!-- {TIMEFRAME} saniyede aynı IP'den ~{threshold}+ farklı URL'ye yönlendirme: tarama.
       Wazuh'un 31151 kuralı sadece 4xx hatalarını sayar; her isteği giriş sayfasına
       yönlendiren uygulamalara yapılan taramalar ona görünmez. Eşik, eğitimdeki normal
       trafikte bir IP'nin ulaştığı en yüksek değerin {RATE_MARGIN:g} katı. -->
  <rule id="{base_id + 1}" level="{RULE_LEVEL}" frequency="{frequency}" timeframe="{TIMEFRAME}" ignore="{IGNORE}">
    <if_matched_sid>{base_id}</if_matched_sid>
    <same_source_ip />
    <different_url />
    <description>RuleLens: aynı kaynaktan çok sayıda farklı URL yönlendirildi (olası tarama).</description>
    <mitre>
      <id>T1595</id>
    </mitre>
    <group>rulelens,attack,web_scan,</group>
  </rule>"""


def write_rules(request_rules, threshold: int) -> int:
    corr_id = FIRST_ID + len(request_rules)
    parts = [request_rule_xml(rid, conds) for rid, conds in request_rules]
    parts.append(correlation_rules_xml(corr_id, threshold))
    OUTPUT.parent.mkdir(exist_ok=True)
    OUTPUT.write_text(
        "<!--\n  RuleLens tarafından üretildi (python -m rulelens.rulegen).\n"
        "  ANN'in riskli bulduğu ama varsayılan Wazuh kurallarının alarm vermediği web istekleri\n"
        "  için. Gereksinim: Wazuh 4.3+ (PCRE2). Eklemeden önce kendi loglarınızda deneyin.\n-->\n"
        f'<group name="rulelens,web,accesslog,">\n\n' + "\n\n".join(parts) + "\n\n</group>\n",
        encoding="utf-8")
    return corr_id


def _engine_with_output() -> RuleEngine:
    rules = load_rules(RULES_DIR)
    for r in parse_rule_file(OUTPUT):
        rules[r.id] = r
    return RuleEngine(rules, DecoderSet.load(DECODERS_DIR))


# --- 3. doğrulama --------------------------------------------------------------------

def evaluate_request_rules(store: dict[str, Request]) -> dict[int, Counter]:
    """Tek istek kurallarının, Wazuh'un sessiz kaldığı isteklerde yakaladıkları (benzersiz kalıplarla)."""
    engine = _engine_with_output()
    per_rule: dict[int, Counter] = defaultdict(Counter)
    for req in store.values():
        res = engine.evaluate(req.raw)
        if not (res.alerted and res.rule_id and res.rule_id >= FIRST_ID):
            continue
        for (split, label), n in req.counts.items():
            per_rule[res.rule_id][f"{split}_{'saldırı' if label else 'normal'}"] += n
            if not req.wazuh_level:
                per_rule[res.rule_id][f"{split}_yeni_{'saldırı' if label else 'normal'}"] += n
    return per_rule


def replay(split: str, log) -> dict:
    """Kurallarla birlikte motoru zaman sırasıyla çalıştırır (korelasyon için şart)."""
    by_group: dict[str, list] = defaultdict(list)
    for s, group, line, label in iter_web((split,)):
        m = _ACCESS.match(line)
        if m:
            by_group[group].append((_ts(m[2]), line, label, m[1]))
    out = Counter()
    ips = defaultdict(set)
    for group, items in by_group.items():
        items.sort(key=lambda x: x[0])
        engine = _engine_with_output()
        for _, line, label, ip in items:
            res = engine.evaluate(line)
            tag = "saldırı" if label else "normal"
            out[f"{tag}_satır"] += 1
            if label:
                ips["saldırgan"].add((group, ip))
            if res.alerted and res.rule_id is not None and res.level >= 7:
                key = "rulelens" if res.rule_id >= FIRST_ID else "wazuh"
                out[f"{key}_{tag}_alarm"] += 1
                if label:
                    ips[f"{key}_yakalanan"].add((group, ip))
        log(f"    {group}: {len(items):,} satır")
    out["saldırgan_ip"] = len(ips["saldırgan"])
    out["wazuh_ip"] = len(ips["wazuh_yakalanan"])
    out["rulelens_ip"] = len(ips["rulelens_yakalanan"] - ips["wazuh_yakalanan"])
    out["toplam_ip"] = len(ips["rulelens_yakalanan"] | ips["wazuh_yakalanan"])
    return dict(out)


# --- rapor ------------------------------------------------------------------------

def _days(split: str) -> float:
    if split == "v1":
        return V1_DAYS
    total = 0.0
    for g in TEST_GROUPS:
        if g.startswith("ait:"):
            s, e = (datetime.strptime(x, "%Y-%m-%d %H:%M") for x in AIT_TIMES[g[4:]][:2])
            total += (e - s).total_seconds() / 86400
    return total


def render(request_rules, per_rule, corr_id, threshold, normal_max, sweep, results) -> str:
    L: list[str] = []
    w = L.append
    names = {"test": "Test (görülmemiş senaryolar)", "v1": "Bağımsız (AIT-LDS v1.1)"}
    w("# Kural Önerileri: ANN + Karar Ağacı + Korelasyon → Wazuh Kuralı")
    w("")
    w(f"> `uv run python -m rulelens.rulegen` ile üretilir. Kurallar: "
      f"[`{OUTPUT.relative_to(ROOT)}`](../{OUTPUT.relative_to(ROOT)}). Gereksinim: Wazuh 4.3+ (PCRE2).")
    w("")
    w("## Sonuç")
    w("")
    w("Seviye ≥ 7 alarmlar, zaman sırasıyla motorda (gerçek etiketlerle):")
    w("")
    w("| | Saldırgan IP | Varsayılan Wazuh yakaladı | **RuleLens ek olarak yakaladı** | RuleLens'in normal trafikteki alarmı |")
    w("|---|---|---|---|---|")
    for split, r in results.items():
        fp = r.get("rulelens_normal_alarm", 0)
        w(f"| {names[split]} | {r['saldırgan_ip']} | {r['wazuh_ip']} | **{r['rulelens_ip']}** | "
          f"{fp:,} (günde ~{fp / _days(split):.1f}) |")
    w("")
    w("Satır bazında:")
    w("")
    w("| | Saldırı satırı | Wazuh alarmı (saldırı) | RuleLens alarmı (saldırı) | Normal satır | RuleLens alarmı (normal) |")
    w("|---|---|---|---|---|---|")
    for split, r in results.items():
        w(f"| {names[split]} | {r.get('saldırı_satır', 0):,} | {r.get('wazuh_saldırı_alarm', 0):,} | "
          f"{r.get('rulelens_saldırı_alarm', 0):,} | {r.get('normal_satır', 0):,} | {r.get('rulelens_normal_alarm', 0):,} |")
    w("")
    w("Korelasyon kuralı bir tarama boyunca her satıra değil, eşik her aşıldığında bir kez alarm verir "
      f"(sonrasında {IGNORE} sn susar). Bu yüzden asıl ölçü \"saldırgan IP yakalandı mı\".")
    w("")
    w("## 1. Korelasyon kuralı: yönlendirme taraması")
    w("")
    w("Wazuh'un tarama kuralı (31151) aynı IP'den gelen **400** hatalarını sayar. Var olmayan her adresi giriş "
      "sayfasına **yönlendiren** (302) uygulamalara (ör. Horde Webmail) yapılan taramalar bu yüzden görünmez. "
      "Bu isteklerin tek tek içeriği çoğu zaman masum görünür (`/DEASLog01.nsf`, `/mail1.box`); saldırıyı belli "
      "eden şey **hacim**.")
    w("")
    w(f"Kural ({corr_id}, {corr_id + 1}): aynı IP'den {TIMEFRAME} saniyede ~{threshold} veya daha fazla **farklı** "
      "URL'ye 3xx yanıtı. `different_url` önemli: aynı adresi sürekli isteyen senkronizasyon istemcileri sayılmaz.")
    w("")
    w(f"**Eşik nasıl öğrenildi?** Eğitimdeki normal trafikte bir IP'nin {TIMEFRAME} saniyede ulaştığı en yüksek "
      f"değer: **{normal_max}**. Eşik = {normal_max} × {RATE_MARGIN:g} ≈ **{threshold}**. Bağımsız veri eşik "
      "seçiminde kullanılmadı.")
    w("")
    w("Farklı eşiklerde, eşiği aşan 3xx satırı sayısı (kural alarmı değil, ham sinyal):")
    w("")
    w("| Eşik | Eğitim normal | Bağımsız: saldırı | Bağımsız: normal |")
    w("|---|---|---|---|")
    for n, tr_n, v1_a, v1_n, v1_total in sweep:
        mark = " ← seçilen" if n == threshold else ""
        w(f"| {n}{mark} | {tr_n:,} | {v1_a:,} / {v1_total:,} | {v1_n:,} |")
    w("")
    w("Bağımsız verideki normal kullanıcılar eğitimdekilerden daha yoğun (aynı makinede birden çok simüle "
      "kullanıcı aynı IP'yi paylaşıyor; gerçek hayatta NAT arkasındaki ofisler gibi). Eşik ne kadar düşükse o "
      "kadar çok tarama yakalanır ama yoğun normal kullanıcılar da alarm üretebilir: **eşiği kendi trafiğinize "
      "göre ayarlayın.**")
    w("")
    w(f"## 2. Tek istek kuralları ({len(request_rules)})")
    w("")
    w("Karar ağacı, ANN'in riskli bulduğu ama Wazuh'un sessiz kaldığı istekleri, ANN'in normal bulduklarından "
      "ayıran koşulları öğrendi. Siteye özgü olmasın diye sadece en az iki farklı ortamın açıklarında geçen URL "
      f"parçaları kullanıldı. Eğitimde en az %{100 * MIN_PRECISION:.0f} kesinlik ve Wazuh'un kaçırdığı en az "
      f"{MIN_NEW} saldırı satırı yakalayan kurallar tutuldu.")
    w("")
    if request_rules:
        w("| ID | Koşul | Eğitim: yeni yakalanan / yanlış | Test: yeni / yanlış | Bağımsız: yeni / yanlış |")
        w("|---|---|---|---|---|")
        for rid, conds in request_rules:
            c = per_rule.get(rid, Counter())
            w(f"| {rid} | {', '.join(x.text() for x in conds)} | {c['train_yeni_saldırı']:,} / {c['train_normal']:,} | "
              f"{c['test_yeni_saldırı']:,} / {c['test_normal']:,} | {c['v1_yeni_saldırı']:,} / {c['v1_normal']:,} |")
    else:
        w("Bu veride ölçütleri karşılayan tek istek kuralı çıkmadı. Sebebi: Wazuh'un kaçırdığı web saldırılarının "
          "çoğu tek istekte değil hacimde görünüyor (yukarıdaki korelasyon kuralı) ya da sadece belirli bir siteye "
          "özgü dosyalara yönelik (ör. WordPress eklenti dosyaları).")
    w("")
    w("## Sınırlamalar")
    w("")
    w("- Kurallar sadece web erişim logları içindir.")
    w("- Eğitimdeki normal trafik birkaç siteden geliyor; eşiği ve kuralları kendi loglarınızla doğrulayın "
      "(`python -m rulelens.rulegen` aynı doğrulamayı yapar).")
    w("- Korelasyon kuralı aynı IP'yi takip eder; dağıtık (çok IP'li) taramaları yakalamaz.")
    w("")
    return "\n".join(L)


def main() -> None:
    t0 = time.time()
    log = lambda m: print(m, flush=True)

    log("1. Tek istek kuralları")
    store = collect_requests()
    threshold = score_and_match(store, log)
    candidates = [(FIRST_ID + i, c) for i, c in enumerate(learn_conditions(store, threshold))]
    write_rules(candidates, threshold=999)
    per_rule = evaluate_request_rules(store)
    kept = []
    for rid, conds in candidates:
        c = per_rule.get(rid, Counter())
        hits, fp = c["train_saldırı"], c["train_normal"]
        if c["train_yeni_saldırı"] >= MIN_NEW and hits / max(hits + fp, 1) >= MIN_PRECISION:
            kept.append(conds)
    request_rules = [(FIRST_ID + i, c) for i, c in enumerate(kept)]
    log(f"  {len(candidates)} aday → {len(request_rules)} kural tutuldu")

    log("2. Korelasyon eşiği (eğitimdeki normal trafikten)")
    normal_profile = redirect_rate_profile(("train",), (0,))
    normal_max = int(normal_profile.max()) if len(normal_profile) else 0
    rate_threshold = max(int(round(normal_max * RATE_MARGIN)), 10)
    log(f"  normal maksimum {normal_max} → eşik {rate_threshold}")
    v1_attack = redirect_rate_profile(("v1",), (1,))
    v1_normal = redirect_rate_profile(("v1",), (0,))
    sweep = [(n, int((normal_profile >= n).sum()), int((v1_attack >= n).sum()), int((v1_normal >= n).sum()),
              len(v1_attack)) for n in sorted({10, 20, 30, 50, 80, 100, rate_threshold})]

    corr_id = write_rules(request_rules, rate_threshold)
    per_rule = evaluate_request_rules(store)
    log(f"  → {OUTPUT.relative_to(ROOT)}")

    log("3. Zaman sıralı doğrulama")
    results = {}
    for split in ("test", "v1"):
        results[split] = replay(split, log)
        r = results[split]
        log(f"  {split}: saldırgan IP {r['saldırgan_ip']} | Wazuh {r['wazuh_ip']} | RuleLens ek {r['rulelens_ip']} | "
            f"RuleLens normal alarmı {r.get('rulelens_normal_alarm', 0)}")
    REPORT.write_text(render(request_rules, per_rule, corr_id, rate_threshold, normal_max, sweep, results),
                      encoding="utf-8")
    log(f"→ {REPORT.relative_to(ROOT)} [{time.time() - t0:.0f} sn]")


if __name__ == "__main__":
    main()
