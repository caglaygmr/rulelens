"""Kural analizörü: gürültülü, hiç tetiklenmeyen ve çakışan kuralları bulur.

İki tür kontrol:

* **Statik** (sadece XML): ebeveyni olmayan kurallar, var olmayan decoder'a
  bağlı kurallar, birebir aynı koşullara sahip kopya kurallar.
* **Dinamik** (loglar motordan geçirilerek):
    - AIT-LDS: satır bazında etiketli, normal trafik içerir → bir kural
      normal trafikte ne sıklıkla alarm veriyor (gürültü), saldırıda ne sıklıkla?
    - CAM-LDS: saldırı adımları → kural hiç çalışıyor mu?
    - Gölgeleme: kuralın koşulları uyuyor ama aynı ebeveyn altında önce denenen
      bir kardeş kazanıyor. Hiç seçilemeyen kural fiilen ölüdür.

Kullanım:
    uv run python -m rulelens.analyzer       # docs/kural-analizi.md üretir
"""

from __future__ import annotations

import json
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from rulelens.data import iter_lines, load_ait_labels
from rulelens.engine.decoders import DecoderSet
from rulelens.engine.engine import RuleEngine
from rulelens.rules.parser import Rule, load_rules

ROOT = Path(__file__).resolve().parents[2]
RULES_DIR = ROOT / "data" / "raw" / "rules"
DECODERS_DIR = ROOT / "data" / "raw" / "decoders"
AIT_DIR = ROOT / "data" / "raw" / "ait"
CAM_STEPS = ROOT / "data" / "raw" / "cam" / "manifestations_filtered" / "steps"
REPORT = ROOT / "docs" / "kural-analizi.md"

# Kural setimizin kapsadığı log türleri (dnsmasq ve audit için kuralımız yok)
LOG_KINDS = ("access.log", "error.log", "auth.log", "syslog", "messages", "daemon.log")

NOISY_MIN_PER_DAY = 1.0     # normal trafikte günde en az bu kadar alarm → gürültü adayı
NOISY_MAX_PRECISION = 0.5   # ve alarmlarının en fazla yarısı saldırıya aitse


@dataclass
class RuleStats:
    normal_alerts: int = 0      # AIT normal satırda son kural olarak, level >= 3
    attack_alerts: int = 0      # AIT saldırı satırında son kural olarak, level >= 3
    cam_final: int = 0          # CAM saldırı adımlarında son kural olarak
    path_hits: int = 0          # zincirde herhangi bir yerde eşleşti (level 0 gruplar dahil)
    final_hits: int = 0         # son kural olarak seçildi
    shadowed_by: Counter = field(default_factory=Counter)


@dataclass
class Analysis:
    rules: dict[int, Rule]
    stats: dict[int, RuleStats]
    normal_days: float
    lines: Counter
    decoders_seen: set[str]
    static: dict[str, list]


# --- statik kontroller -----------------------------------------------------

def static_checks(rules: dict[int, Rule], decoders: DecoderSet) -> dict[str, list]:
    decoder_names = {d.name for d in decoders.roots}
    groups = {g for r in rules.values() for g in r.groups}
    out: dict[str, list] = {"orphan": [], "missing_decoder": [], "missing_group": [],
                            "duplicate": [], "unsupported": []}
    for r in rules.values():
        missing = [p for p in r.parents if p not in rules]
        if missing:
            out["orphan"].append((r.id, missing))
        if r.decoded_as and r.decoded_as not in decoder_names:
            out["missing_decoder"].append((r.id, r.decoded_as))
        bad_groups = [g for g in r.if_group + r.if_matched_group if g not in groups]
        if bad_groups:
            out["missing_group"].append((r.id, bad_groups))
        if r.unsupported:
            out["unsupported"].append((r.id, r.unsupported))
    signature: dict[tuple, list[int]] = defaultdict(list)
    for r in rules.values():
        if not r.conditions and not r.decoded_as:
            continue
        key = (tuple(sorted(r.parents)), tuple(sorted(r.if_group)), r.decoded_as, r.category,
               tuple(sorted((c.key, c.value, c.negate) for c in r.conditions)),
               r.frequency, r.timeframe, tuple(sorted(r.flags)))
        signature[key].append(r.id)
    out["duplicate"] = [ids for ids in signature.values() if len(ids) > 1]
    return out


# --- dinamik analiz ----------------------------------------------------------

def _log_kind(path: Path) -> str | None:
    name = path.name.removesuffix(".gz")
    for kind in LOG_KINDS:
        if name == kind or name.startswith(kind + ".") or name.endswith("-" + kind) \
                or (kind.endswith(".log") and f"-{kind}." in name):
            return kind
    return None


def _ts(line: str) -> float | None:
    try:
        if "[" in line and "/" in line.split("[", 1)[1][:12]:
            raw = line.split("[", 1)[1].split("]", 1)[0]
            return datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z").timestamp()
        return datetime.strptime(f"2000 {line[:15]}", "%Y %b %d %H:%M:%S").timestamp()
    except ValueError:
        return None


def _new_engine(rules, decoders) -> RuleEngine:
    return RuleEngine(rules, decoders)


def _run_file(engine: RuleEngine, lines, labels, stats, decoders_seen, source: str) -> tuple[float, float]:
    first = last = None
    for i, line in enumerate(lines, 1):
        res = engine.evaluate(line, trace=True)
        if res.event.decoder:
            decoders_seen.add(res.event.decoder)
        if labels is not None and i not in labels:
            t = _ts(line)
            if t is not None:
                first = t if first is None else min(first, t)
                last = t if last is None else max(last, t)
        for rid in res.path:
            stats[rid].path_hits += 1
        for rid, winner in res.shadowed:
            stats[rid].shadowed_by[winner] += 1
        if res.rule_id is None:
            continue
        st = stats[res.rule_id]
        st.final_hits += 1
        if source == "cam":
            st.cam_final += res.alerted
        elif res.alerted:
            if i in labels:
                st.attack_alerts += 1
            else:
                st.normal_alerts += 1
    return first or 0.0, last or 0.0


def analyze(progress: bool = True) -> Analysis:
    rules = load_rules(RULES_DIR)
    decoders = DecoderSet.load(DECODERS_DIR)
    stats: dict[int, RuleStats] = defaultdict(RuleStats)
    lines = Counter()
    decoders_seen: set[str] = set()
    normal_seconds = 0.0
    started = time.time()

    # AIT-LDS: etiketli; etiketsiz satırlar normal trafik
    for scenario in sorted(p for p in AIT_DIR.iterdir() if p.is_dir()):
        for log in sorted((scenario / "gather").rglob("*.gz")):
            kind = _log_kind(log)
            if kind is None:
                continue
            rel = log.relative_to(scenario / "gather").with_suffix("")
            labels = load_ait_labels(scenario / "labels" / rel)
            content = list(iter_lines(log))
            first, last = _run_file(_new_engine(rules, decoders), content, labels, stats,
                                    decoders_seen, "ait")
            normal_seconds += max(0.0, last - first)
            lines[("ait", kind, "saldırı")] += len(labels)
            lines[("ait", kind, "normal")] += len(content) - len(labels)
            if progress:
                print(f"  [{time.time() - started:5.0f} sn] AIT {scenario.name}/{rel.name}: {len(content):,} satır",
                      flush=True)

    # CAM-LDS: saldırı adımları (Wazuh'un okuduğu türden host logları)
    for step in sorted(CAM_STEPS.iterdir()):
        for log in sorted(step.rglob("*.gz")):
            if log.relative_to(step).parts[0] in ("attacker", "wazuh"):
                continue
            kind = _log_kind(log)
            if kind is None:
                continue
            content = list(iter_lines(log))
            _run_file(_new_engine(rules, decoders), content, None, stats, decoders_seen, "cam")
            lines[("cam", kind, "saldırı")] += len(content)
    if progress:
        print(f"  [{time.time() - started:5.0f} sn] CAM-LDS bitti", flush=True)

    return Analysis(rules, dict(stats), normal_seconds / 86400, lines, decoders_seen,
                    static_checks(rules, decoders))


# --- sınıflandırma ---------------------------------------------------------

def _root_of(rid: int, rules: dict[int, Rule], memo: dict) -> set[int]:
    """Bir kuralın bağlı olduğu kök kurallar (if_sid / if_group zinciri yukarı)."""
    if rid in memo:
        return memo[rid]
    memo[rid] = set()
    r = rules[rid]
    parents = [p for p in r.parents if p in rules]
    for g in r.if_group + r.if_matched_group:
        parents += [o.id for o in rules.values() if g in o.groups and o.id != rid]
    if not parents:
        memo[rid] = {rid}
    else:
        memo[rid] = set().union(*(_root_of(p, rules, memo) for p in parents))
    return memo[rid]


def classify(a: Analysis) -> dict[str, list]:
    rules, stats = a.rules, a.stats
    get = lambda rid: stats.get(rid, RuleStats())
    memo: dict = {}

    def applicable(rid: int) -> bool:
        # Kural, verimizde gerçekten görülen bir log türüne mi bağlı?
        for root in _root_of(rid, rules, memo):
            r = rules[root]
            if r.decoded_as in a.decoders_seen or r.category == "web-log":
                return True
            if get(root).path_hits:
                return True
        return False

    noisy = []
    for rid, st in stats.items():
        alerts = st.normal_alerts + st.attack_alerts
        if not alerts or not a.normal_days:
            continue
        per_day = st.normal_alerts / a.normal_days
        precision = st.attack_alerts / alerts
        if per_day >= NOISY_MIN_PER_DAY and precision <= NOISY_MAX_PRECISION:
            noisy.append((rid, per_day, precision, st.normal_alerts, st.attack_alerts))
    noisy.sort(key=lambda x: -x[1])

    shadowed = []
    for rid, st in stats.items():
        if st.shadowed_by and st.final_hits == 0:
            by, n = st.shadowed_by.most_common(1)[0]
            shadowed.append((rid, by, n, sum(st.shadowed_by.values())))
    shadowed.sort(key=lambda x: -x[3])
    shadowed_ids = {x[0] for x in shadowed}

    never = []
    for rid, r in rules.items():
        if get(rid).path_hits or rid in shadowed_ids or r.level == 0 and not r.conditions:
            continue
        if not applicable(rid):
            continue
        parent_dead = any(p in rules and not get(p).path_hits for p in r.parents)
        never.append((rid, parent_dead))

    useful = []
    for rid, st in stats.items():
        alerts = st.normal_alerts + st.attack_alerts
        if st.attack_alerts >= 10 and st.attack_alerts / alerts >= 0.9:
            useful.append((rid, st.attack_alerts, st.normal_alerts, st.cam_final))
    useful.sort(key=lambda x: -x[1])

    return {"noisy": noisy, "shadowed": shadowed, "never": never, "useful": useful}


# --- rapor -----------------------------------------------------------------

def _desc(r: Rule, n: int = 60) -> str:
    return r.description.replace("|", "/")[:n]


def render(a: Analysis, c: dict[str, list]) -> str:
    rules = a.rules
    L: list[str] = []
    w = L.append
    ait_normal = sum(v for (src, _, lab), v in a.lines.items() if src == "ait" and lab == "normal")
    ait_attack = sum(v for (src, _, lab), v in a.lines.items() if src == "ait" and lab == "saldırı")
    cam = sum(v for (src, _, _), v in a.lines.items() if src == "cam")
    never_alive_parent = [x for x in c["never"] if not x[1]]

    w("# Wazuh Kural Analizi: Gürültü, Ölü ve Çakışan Kurallar")
    w("")
    w(f"> `uv run python -m rulelens.analyzer` ile otomatik üretilir. Kural seti: Wazuh v4.9.2, "
      f"{len(rules)} kural (syslog, PAM, SSH, sudo/su, web, Apache, WordPress).")
    w("")
    w("## Özet")
    w("")
    w(f"- **Gürültülü:** {len(c['noisy'])} kural normal trafikte günde ≥ {NOISY_MIN_PER_DAY:g} alarm üretiyor "
      f"ve alarmlarının en az yarısı saldırıyla ilgisiz.")
    w(f"- **Gölgelenen:** {len(c['shadowed'])} kuralın koşulları loglara uyduğu halde, aynı ebeveyn altında "
      "önce denenen bir kardeş kural **bu veride her seferinde kazandı**.")
    w(f"- **Hiç tetiklenmeyen:** İlgili log türü verimizde olduğu halde {len(c['never'])} kural hiç eşleşmedi "
      f"({len(never_alive_parent)} tanesinin ebeveyni çalışıyor; yani sorun kuralın kendi koşulunda).")
    w(f"- **İşini iyi yapan:** {len(c['useful'])} kural alarmlarının ≥ %90'ını saldırı satırlarında veriyor.")
    w("")
    w("## Veri")
    w("")
    w(f"- **AIT-LDS** (8 senaryo, satır bazında etiketli): {ait_normal:,} normal, {ait_attack:,} saldırı satırı; "
      f"normal trafik toplam ~{a.normal_days:.1f} gün.")
    w(f"- **CAM-LDS** (saldırı adımları): {cam:,} satır.")
    w("")
    w("| Kaynak | Log | Etiket | Satır |")
    w("|---|---|---|---|")
    for (src, kind, lab), v in sorted(a.lines.items()):
        w(f"| {src.upper()} | `{kind}` | {lab} | {v:,} |")
    w("")
    w("Bir satırın alarmı, motorun o satır için seçtiği **son kurala** yazılır (Wazuh'ta olduğu gibi), "
      "alarm eşiği level ≥ 3. Motor gerçek Wazuh ile ~%89 uyumludur "
      "([not 04](notlar/04-eslestirme-motoru.md)).")
    w("")

    w("## 1. Gürültülü kurallar")
    w("")
    w("Normal kullanıcı trafiğinde sık alarm verip saldırıyı ayırt edemeyen kurallar. Bunlar analisti "
      "yorar (alert fatigue) ve gerçek alarmları gömer. Çözüm genelde kuralı silmek değil; "
      "**koşulu daraltmak** (ör. bilinen iyi kaynakları hariç tutmak) ya da **seviyesini düşürmek**.")
    w("")
    w("| Kural | Level | Açıklama | Normal alarm/gün | Normal | Saldırı | Kesinlik |")
    w("|---|---|---|---|---|---|---|")
    for rid, per_day, prec, n, att in c["noisy"][:25]:
        r = rules[rid]
        w(f"| {rid} | {r.level} | {_desc(r)} | {per_day:.1f} | {n:,} | {att:,} | %{100 * prec:.0f} |")
    if not c["noisy"]:
        w("| – | | Eşik üstünde gürültülü kural bulunmadı | | | | |")
    w("")

    w("## 2. Gölgelenen (çakışan) kurallar")
    w("")
    w("Wazuh kardeş kuralları sırayla dener ve ilk eşleşeni seçer. Aşağıdaki kuralların koşulları log "
      "satırlarına uyduğu halde bu veride her seferinde bir kardeşe kaybettiler. İki durum var:")
    w("")
    w("- **Gerçek çakışma:** İki kural aynı şeyi arıyorsa (ör. iki ayrı \"SQL injection\" kuralı), "
      "kaybeden kural fiilen ölüdür. Birleştirilmeli ya da koşulu ayrıştırılmalı.")
    w("- **Veri kaynaklı:** Kaybeden kural başka durumlarda kazanabilir (ör. 5716, *var olan* bir "
      "kullanıcının yanlış şifresinde seçilir; bu veride tüm denemeler olmayan kullanıcılarla yapılmış).")
    w("")
    w("| Kural | Level | Açıklama | Kazanan kardeş | Kaybettiği satır |")
    w("|---|---|---|---|---|")
    for rid, by, n, total in c["shadowed"][:30]:
        r, b = rules[rid], rules[by]
        w(f"| {rid} | {r.level} | {_desc(r, 45)} | {by} (L{b.level}) {_desc(b, 35)} | {total:,} |")
    w("")

    w("## 3. Hiç tetiklenmeyen kurallar")
    w("")
    w("İlgili log türü (decoder) verimizde bol olduğu halde bir kez bile eşleşmeyen kurallar. Bu, kuralın "
      "**yanlış olduğu** anlamına gelmez: koruduğu saldırı bu veride hiç yaşanmamış olabilir. Ama ebeveyni "
      "çalıştığı halde hiç eşleşmeyen bir kural, ya çok nadir bir durumu ya da artık değişmiş bir log "
      "biçimini hedefliyordur; gözden geçirilmeye değer.")
    w("")
    w("| Kural | Level | Açıklama | Dosya | Ebeveyni çalışıyor mu? |")
    w("|---|---|---|---|---|")
    for rid, parent_dead in sorted(c["never"], key=lambda x: (x[1], -rules[x[0]].level)):
        r = rules[rid]
        w(f"| {rid} | {r.level} | {_desc(r, 55)} | `{r.source_file}` | {'hayır' if parent_dead else 'evet'} |")
    w("")

    w("## 4. İşini iyi yapan kurallar")
    w("")
    w("Karşılaştırma için: AIT-LDS'te alarmlarının ≥ %90'ı saldırı satırlarında olan kurallar.")
    w("")
    w("| Kural | Level | Açıklama | Saldırı | Normal | CAM-LDS |")
    w("|---|---|---|---|---|---|")
    for rid, att, n, cam_n in c["useful"][:20]:
        r = rules[rid]
        w(f"| {rid} | {r.level} | {_desc(r)} | {att:,} | {n:,} | {cam_n:,} |")
    w("")

    s = a.static
    w("## 5. Statik kontroller (XML)")
    w("")
    w(f"- Ebeveyni olmayan kural: **{len(s['orphan'])}**")
    w(f"- Var olmayan decoder'a bağlı kural: **{len(s['missing_decoder'])}**"
      + (" (" + ", ".join(f"{rid}→`{d}`" for rid, d in s["missing_decoder"][:10]) + ")" if s["missing_decoder"] else ""))
    w(f"- Var olmayan gruba bağlı kural (`if_group`): **{len(s['missing_group'])}**")
    w(f"- Birebir aynı koşullara sahip kural grubu: **{len(s['duplicate'])}**"
      + (" (" + "; ".join(", ".join(map(str, g)) for g in s["duplicate"][:10]) + ")" if s["duplicate"] else ""))
    w(f"- Motorun desteklemediği etiket içeren kural: **{len(s['unsupported'])}**")
    w("")
    if s["missing_decoder"]:
        w("Var olmayan decoder uyarıları, bu analizde yalnızca bir kısım decoder dosyası yüklendiği için "
          "beklenen bir durumdur; tam Wazuh kurulumunda bu decoder'lar mevcuttur.")
        w("")

    w("## Sınırlamalar")
    w("")
    w("- **Gürültü ölçümü AIT-LDS'in simüle edilmiş normal trafiğine dayanır.** Gerçek bir ortamın normal "
      "trafiği daha çeşitlidir; RuleLens'in hedefi bu analizi kullanıcının kendi loglarında çalıştırmaktır.")
    w("- Sadece motorun desteklediği log türleri (syslog/auth, Apache access/error) incelendi; auditd ve DNS "
      "kuralları bu analizde yok.")
    w("- \"Hiç tetiklenmeyen\" sonucu verinin kapsamına bağlıdır: verideki saldırı türleri sınırlı.")
    w("- Gölgeleme analizi korelasyon (`frequency`) ve \"ilk kez görüldü\" (`if_fts`) kurallarını kapsamaz.")
    w("")
    return "\n".join(L)


def main() -> None:
    a = analyze()
    c = classify(a)
    REPORT.write_text(render(a, c), encoding="utf-8")
    print(f"→ {REPORT.relative_to(ROOT)}")
    for k, v in c.items():
        print(f"  {k:10} {len(v)}")


if __name__ == "__main__":
    main()
