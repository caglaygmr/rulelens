"""Kapsam analizi: Wazuh hangi saldırı adımlarını yakalıyor, hangilerini kaçırıyor?

CAM-LDS'teki her saldırı adımı (MITRE tekniği etiketli) şu sınıflardan birine girer:

  DETECTED        Wazuh host alert'i level >= 7
  WEAK            Wazuh host alert'i var ama en yüksek level 3-6
  RULE_GAP        Wazuh ajanı olan bir makinede, Wazuh'un okuduğu bir kaynakta log var;
                  alarm yok → EKSİK KURAL
  COLLECTION_GAP  Loglar yalnızca ajanı olmayan makinelerde ya da Wazuh'un okumadığı
                  dosyalarda → EKSİK TOPLAMA
  NO_HOST_TRACE   Adım hedef sistemde log bırakmamış (ör. dışarıdan tarama)

"Host alert'i" sayılmayanlar: Suricata (ağ IDS) kaynaklı alert'ler ve Wazuh'un
kendi iç uyarıları (ör. 203 "ajan kuyruğu doldu").

Kullanım:
    uv run python -m rulelens.coverage            # docs/kapsam-raporu.md üretir
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from rulelens.data import iter_lines

ROOT = Path(__file__).resolve().parents[2]
STEPS = ROOT / "data" / "raw" / "cam" / "manifestations_filtered" / "steps"
REPORT = ROOT / "docs" / "kapsam-raporu.md"

# CAM-LDS test ortamında Wazuh'un okuduğu kaynaklar (alert'lerin "location" alanından).
# syslog ailesi (syslog, messages, daemon, kern, cron) journald üzerinden okunuyor.
MONITORED = ("access.log", "error.log", "auth.log", "audit.log",
             "syslog", "messages", "daemon.log", "kern.log", "cron.log")
NETWORK = ("fast.log", "eve.json")  # Suricata: host logu değil

DETECT_LEVEL = 7

TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery",
    "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact",
]


class Outcome(str, Enum):
    DETECTED = "Yakalandı"
    WEAK = "Zayıf alarm"
    RULE_GAP = "Kural açığı"
    COLLECTION_GAP = "Toplama açığı"
    NO_HOST_TRACE = "Host izi yok"


def agent_hosts(steps_dir: Path = STEPS) -> set[str]:
    """Wazuh ajanı kurulu makineler: alert'lerde 'agent.name' olarak görünenler."""
    names = set()
    for path in steps_dir.rglob("alerts.json.gz"):
        for line in iter_lines(path):
            names.add(json.loads(line).get("agent", {}).get("name"))
    return {n for n in names if n}


@dataclass
class Step:
    name: str
    techniques: list[str]
    technique_names: dict[str, str]
    tactic: str
    outcome: Outcome
    max_level: int
    rules: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    unmonitored: list[str] = field(default_factory=list)   # "makine:dosya"
    hosts: list[str] = field(default_factory=list)
    flooding: bool = False


def _is_host_alert(alert: dict) -> bool:
    rule = alert["rule"]
    groups = rule.get("groups", [])
    location = alert.get("location") or ""
    if "suricata" in groups or any(location.endswith(n) for n in NETWORK):
        return False
    if "agent_flooding" in groups or location in ("wazuh-agent", "logcollector", "wazuh-remoted"):
        return False
    return True


def _metadata(step: Path) -> dict:
    try:
        return json.loads(next(iter_lines(step / "attacker/logs/attackmate.json")))["parameters"].get("metadata") or {}
    except (FileNotFoundError, StopIteration, KeyError, json.JSONDecodeError):
        return {}


def _source_kind(path: Path) -> str:
    name = path.name.removesuffix(".gz")
    for kind in MONITORED + NETWORK:
        if name == kind or name.startswith(kind + ".") or name.startswith(kind.split(".")[0] + ".log"):
            return kind
    return name


def analyze_step(step: Path, agents: set[str]) -> Step | None:
    meta = _metadata(step)
    techniques = [t.strip() for t in (meta.get("techniques") or "").split(",") if t.strip()]
    if not techniques:
        return None
    name_key = next((k for k in meta if k.startswith("technique_name")), None)
    names = [n.strip().strip('"') for n in (meta.get(name_key) or "").split(",")] if name_key else []
    technique_names = dict(zip(techniques, names)) if len(names) == len(techniques) else {}
    tactic = (meta.get("tactics") or meta.get("tactic") or "?").split(",")[0].strip()

    host_logs = [p for p in step.rglob("*.gz") if p.relative_to(step).parts[0] not in ("attacker", "wazuh")]
    traces = {(p.relative_to(step).parts[0], _source_kind(p)) for p in host_logs}
    traces = {(h, k) for h, k in traces if k not in NETWORK}
    sources = sorted(f"{h}:{k}" for h, k in traces if h in agents and k in MONITORED)
    unmonitored = sorted(f"{h}:{k}" for h, k in traces if not (h in agents and k in MONITORED))
    hosts = sorted({h for h, _ in traces})

    max_level, rules, flooding = 0, Counter(), False
    for path in step.rglob("alerts.json.gz"):
        for line in iter_lines(path):
            alert = json.loads(line)
            if "agent_flooding" in alert["rule"].get("groups", []):
                flooding = True
            if not _is_host_alert(alert):
                continue
            level = alert["rule"]["level"]
            max_level = max(max_level, level)
            rules[f'{alert["rule"]["id"]} (L{level}) {alert["rule"]["description"][:50]}'] += 1

    if max_level >= DETECT_LEVEL:
        outcome = Outcome.DETECTED
    elif max_level >= 3:
        outcome = Outcome.WEAK
    elif sources:
        outcome = Outcome.RULE_GAP
    elif unmonitored:
        outcome = Outcome.COLLECTION_GAP
    else:
        outcome = Outcome.NO_HOST_TRACE
    return Step(step.name, techniques, technique_names, tactic, outcome, max_level,
                [r for r, _ in rules.most_common(3)], sources, unmonitored, hosts, flooding)


def analyze(steps_dir: Path = STEPS) -> tuple[list[Step], set[str]]:
    agents = agent_hosts(steps_dir)
    return [s for p in sorted(steps_dir.iterdir()) if (s := analyze_step(p, agents))], agents


# --- rapor --------------------------------------------------------------------

def _pct(a: int, b: int) -> str:
    return f"%{100 * a / b:.0f}" if b else "-"


def _outcome_row(counter: Counter, total: int) -> str:
    return " | ".join(f"{counter[o]} ({_pct(counter[o], total)})" for o in Outcome)


def render(steps: list[Step], agents: set[str]) -> str:
    total = len(steps)
    by_outcome = Counter(s.outcome for s in steps)
    visible = [s for s in steps if s.outcome != Outcome.NO_HOST_TRACE]
    detected = by_outcome[Outcome.DETECTED]
    gaps = by_outcome[Outcome.RULE_GAP] + by_outcome[Outcome.WEAK]

    tech: dict[str, Counter] = defaultdict(Counter)
    tech_name: dict[str, str] = {}
    tech_tactic: dict[str, Counter] = defaultdict(Counter)
    for s in steps:
        for t in s.techniques:
            tech[t][s.outcome] += 1
            tech_tactic[t][s.tactic] += 1
            if t in s.technique_names:
                tech_name.setdefault(t, s.technique_names[t])

    def visible_count(c: Counter) -> int:
        return sum(v for o, v in c.items() if o != Outcome.NO_HOST_TRACE)

    techs_visible = [t for t, c in tech.items() if visible_count(c)]
    techs_never = sorted(t for t in techs_visible if tech[t][Outcome.DETECTED] == 0)
    techs_rule_gap = [t for t in techs_never if tech[t][Outcome.RULE_GAP] + tech[t][Outcome.WEAK]]

    tactic: dict[str, Counter] = defaultdict(Counter)
    for s in steps:
        tactic[s.tactic][s.outcome] += 1

    gap_steps = [s for s in steps if s.outcome == Outcome.COLLECTION_GAP]
    unmon_hosts = Counter(h for s in gap_steps for h in {u.split(":")[0] for u in s.unmonitored})
    unmon_files = Counter(u for s in gap_steps for u in s.unmonitored if u.split(":")[0] in agents)
    all_hosts = sorted({h for s in steps for h in s.hosts})
    no_agent = [h for h in all_hosts if h not in agents]
    flooding_steps = [s for s in steps if s.flooding]
    flooded_gaps = sum(1 for s in flooding_steps if s.outcome == Outcome.RULE_GAP)

    L: list[str] = []
    w = L.append
    w("# Wazuh Kapsam Raporu: Hangi Saldırılar Görünmez Kalıyor?")
    w("")
    w("> `uv run python -m rulelens.coverage` ile otomatik üretilir. Veri: "
      "[CAM-LDS](https://zenodo.org/records/18861762) (AIT, 2026), "
      f"{total} etiketli saldırı adımı, {len(tech)} MITRE ATT&CK tekniği.")
    w("")
    w("## Özet")
    w("")
    w(f"- Hedef sistemde iz bırakan **{len(visible)}** saldırı adımının yalnızca "
      f"**{detected} tanesinde ({_pct(detected, len(visible))})** Wazuh level ≥ {DETECT_LEVEL} bir host alarmı üretti.")
    w(f"- **{by_outcome[Outcome.RULE_GAP]} adımda** saldırı, Wazuh'un zaten okuduğu bir log dosyasına "
      f"iz bıraktı ama **hiçbir kural tetiklenmedi**. {by_outcome[Outcome.WEAK]} adımda ise sadece "
      "düşük seviyeli (3–6), dikkat çekmeyecek alarmlar çıktı.")
    w(f"- Hedefte iz bırakan **{len(techs_visible)} teknikten {len(techs_never)} tanesi** hiçbir adımda "
      f"level ≥ {DETECT_LEVEL} alarm almadı.")
    w(f"- **{by_outcome[Outcome.COLLECTION_GAP]} adımın** izleri yalnızca Wazuh'un hiç görmediği yerlerde "
      f"kaldı (toplama açığı): saldırıdan etkilenen {len(all_hosts)} makinenin yalnızca "
      f"{len([h for h in all_hosts if h in agents])} tanesinde Wazuh ajanı var.")
    w(f"- **{len(flooding_steps)} adımda** Wazuh ajanının kuyruğu doldu (kural 203/202): yoğun "
      "saldırı sırasında olaylar **hiç işlenmeden kayboldu**.")
    w("")
    w("## Bu neden önemli? RuleLens neden gerekli?")
    w("")
    w("Bir SIEM'in değeri, saldırıyı **gördüğü** anda değil, **alarm verdiği** anda ortaya çıkar. "
      "Bu ölçümde saldırıların büyük çoğunluğu log bırakıyor ve logların önemli kısmı zaten "
      "Wazuh'a ulaşıyor, ama kural seti bunları anlamlı bir alarma çeviremiyor. Sorun verinin "
      "eksikliği değil, **kuralların eksikliği**.")
    w("")
    w("Bu açığı elle kapatmak zor:")
    w("")
    w("- Varsayılan Wazuh kural setinde yüzlerce kural var ve hangisinin hangi tekniği "
      "kapsadığını gösteren bir harita yok.")
    w("- Kaçırılan bir saldırıyı fark etmek için önce o saldırının yaşanmış olması ve birinin "
      "loglara geriye dönük bakması gerekiyor.")
    w("- Yeni kural yazmak, gürültüyü artırma riski taşıyor. Zaten yoğun saldırıda ajanın "
      "kuyruğu dolup olaylar kayboluyor.")
    w("")
    w("RuleLens bu süreci otomatikleştirmeyi hedefliyor: Kural setini Wazuh kurmadan çalıştırıp "
      "(eşleştirme motoru, gerçek Wazuh ile ~%89 uyumlu), kaçırılan saldırı adımlarını bulup, "
      "ML ile riskli olanları ayırarak **bu açıkları kapatacak Wazuh kurallarını önermek**.")
    w("")
    w("## Yöntem")
    w("")
    w("Her saldırı adımı, hedef sistemlerde bıraktığı loglar ve aynı zaman aralığında Wazuh'un "
      "ürettiği alert'lerle birlikte incelendi. Sınıflar:")
    w("")
    w("| Sınıf | Tanım |")
    w("|---|---|")
    w(f"| {Outcome.DETECTED.value} | Wazuh host alert'i, level ≥ {DETECT_LEVEL} |")
    w(f"| {Outcome.WEAK.value} | Host alert'i var ama en yüksek level 3–6 (çoğu ortamda kimse bakmaz) |")
    w(f"| {Outcome.RULE_GAP.value} | Wazuh ajanı olan bir makinede, Wazuh'un okuduğu bir kaynakta log var; alarm yok |")
    w(f"| {Outcome.COLLECTION_GAP.value} | Loglar yalnızca ajanı olmayan makinelerde ya da Wazuh'un okumadığı dosyalarda |")
    w(f"| {Outcome.NO_HOST_TRACE.value} | Adım hedef sistemde log bırakmamış (ağ tarafının işi) |")
    w("")
    w("Host alert'i sayılmayanlar: Suricata (ağ IDS) kaynaklı alert'ler ve Wazuh'un kendi iç "
      "uyarıları (ör. 203 \"Agent event queue is full\"). Ajan kurulu makineler alert'lerdeki "
      f"`agent.name` alanından ({', '.join(f'`{a}`' for a in sorted(agents))}), okunan kaynaklar "
      f"`location` alanından çıkarıldı: {', '.join(f'`{m}`' for m in MONITORED)}.")
    w("")
    w("## Genel sonuç")
    w("")
    w("| | " + " | ".join(o.value for o in Outcome) + " |")
    w("|---|" + "---|" * len(Outcome))
    w(f"| **{total} adım** | " + _outcome_row(by_outcome, total) + " |")
    w("")
    w("## Taktiklere göre")
    w("")
    w("| Taktik | Adım | " + " | ".join(o.value for o in Outcome) + " |")
    w("|---|---|" + "---|" * len(Outcome))
    for t in sorted(tactic, key=lambda x: TACTIC_ORDER.index(x) if x in TACTIC_ORDER else 99):
        c = tactic[t]
        n = sum(c.values())
        w(f"| {t} | {n} | " + " | ".join(str(c[o]) for o in Outcome) + " |")
    w("")
    w(f"## Hiç yakalanmayan teknikler ({len(techs_never)})")
    w("")
    w(f"Hedefte iz bırakıp hiçbir adımda level ≥ {DETECT_LEVEL} alarm almayan teknikler. "
      "Önce **kural açığı** olanlar: log Wazuh'a ulaşıyor, yani doğru bir kuralla yakalanabilirler.")
    w("")
    w("| Teknik | Ad | Taktik | Adım | " + " | ".join(o.value for o in Outcome if o != Outcome.DETECTED) + " |")
    w("|---|---|---|---|" + "---|" * (len(Outcome) - 1))
    order = sorted(techs_never, key=lambda t: (-(tech[t][Outcome.RULE_GAP] + tech[t][Outcome.WEAK]), t))
    for t in order:
        c = tech[t]
        tac = tech_tactic[t].most_common(1)[0][0]
        w(f"| [{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/) | {tech_name.get(t, '')} | "
          f"{tac} | {sum(c.values())} | " + " | ".join(str(c[o]) for o in Outcome if o != Outcome.DETECTED) + " |")
    w("")
    caught = sorted((t for t in techs_visible if tech[t][Outcome.DETECTED]),
                    key=lambda t: -tech[t][Outcome.DETECTED] / visible_count(tech[t]))
    w(f"## En az bir kez yakalanan teknikler ({len(caught)})")
    w("")
    w("| Teknik | Ad | Yakalanan / izi görünen adım |")
    w("|---|---|---|")
    for t in caught:
        c = tech[t]
        w(f"| {t} | {tech_name.get(t, '')} | {c[Outcome.DETECTED]} / {visible_count(c)} |")
    w("")
    w("## Toplama açığı: Wazuh'un görmediği yerler")
    w("")
    w(f"Saldırıdan etkilenen makinelerden **{len(no_agent)} tanesinde Wazuh ajanı yok**: "
      f"{', '.join(f'`{h}`' for h in no_agent)}. Bu makinelerdeki izler kural yazılarak değil, "
      "ajan kurularak görünür hale gelir.")
    w("")
    w("| Ajansız makine | Yalnızca orada iz bırakan adım |")
    w("|---|---|")
    for h, v in unmon_hosts.most_common():
        if h not in agents:
            w(f"| `{h}` | {v} |")
    if unmon_files:
        w("")
        w("Ajanı olan makinelerde Wazuh'un okumadığı dosyalar (`<localfile>` ile eklenebilir):")
        w("")
        w("| Dosya | Adım |")
        w("|---|---|")
        for k, v in unmon_files.most_common(10):
            w(f"| `{k}` | {v} |")
    w("")
    w("## Olay kaybı")
    w("")
    w(f"{len(flooding_steps)} adımda Wazuh ajanı \"event queue is full\" uyarısı verdi. Örneğin "
      "Nikto taraması sırasında ~195 bin web isteği Wazuh tarafından hiç işlenmedi (bkz. "
      "[not 04](notlar/04-eslestirme-motoru.md)). Bir saldırgan önce gürültülü bir tarama yapıp "
      "asıl saldırıyı o sırada gizleyebilir.")
    w("")
    if flooded_gaps:
        w(f"Bu adımların {flooded_gaps} tanesi \"kural açığı\" olarak sınıflandı; bunlarda alarm "
          "eksikliğinin bir kısmı kaybolan olaylardan kaynaklanıyor olabilir. Çıkarılsalar bile "
          f"{by_outcome[Outcome.RULE_GAP] - flooded_gaps} kural açığı adımı kalıyor.")
    else:
        w("Kuyruğun dolduğu adımların hiçbiri \"kural açığı\" olarak sınıflanmadı; yani kural "
          "açığı sonuçları olay kaybından etkilenmiyor.")
    w("")
    w("## Sınırlamalar")
    w("")
    w("- Sonuçlar CAM-LDS test ortamındaki **Wazuh kurulumuna** aittir (kural seti sürümü, auditd "
      "kuralları ve hangi dosyaların izlendiği). Farklı bir kurulumda oranlar değişir; ama yöntem aynı kalır.")
    w("- Bir adımın alert'leri, adımın zaman aralığına göre eşleştirildi. Aynı anda gerçekleşen "
      "başka bir olay yanlışlıkla bir adıma yazılmış olabilir. Bu durum sonucu **iyimser** yönde etkiler.")
    w("- CAM-LDS'te normal kullanıcı trafiği yok; bu rapor yanlış alarmları (false positive) ölçmez. "
      "Onun için AIT-LDS kullanılıyor.")
    w("- Teknik etiketleri saldırı aracının (AttackMate) beyanıdır; bir adım birden çok tekniğe sayılabilir.")
    w("")
    return "\n".join(L)


def main() -> None:
    steps, agents = analyze()
    REPORT.write_text(render(steps, agents), encoding="utf-8")
    c = Counter(s.outcome for s in steps)
    print(f"{len(steps)} adım analiz edildi → {REPORT.relative_to(ROOT)}")
    for o in Outcome:
        print(f"  {o.value:15} {c[o]}")


if __name__ == "__main__":
    main()
