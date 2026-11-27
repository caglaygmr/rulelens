"""Eşleştirme motorunu gerçek Wazuh alert'leriyle karşılaştırır (CAM-LDS).

Her saldırı adımında Wazuh'un izlediği log dosyalarını (içindeki en az bir satır
alert üretmişse izleniyor sayılır) satır satır motordan geçiririz:

  * Wazuh alert verdiyse   → motor aynı kural ID'sini buluyor mu?
  * Wazuh sessiz kaldıysa  → motor da alert vermiyor mu (level < 3)?

Kullanım:
    uv run python scripts/validate_engine.py [--order level0_first|level_desc|load] [--freq-offset 2] [--show 15]
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

from rulelens.data import iter_lines
from rulelens.engine.engine import RuleEngine

ROOT = Path(__file__).resolve().parent.parent
STEPS = ROOT / "data" / "raw" / "cam" / "manifestations_filtered" / "steps"
LOG_KINDS = ("access.log", "error.log", "auth.log")


def wazuh_alerts(step: Path) -> dict[str, list[str]]:
    """full_log → Wazuh'un o satır için verdiği kural ID'leri (Suricata hariç)."""
    out: dict[str, list[str]] = defaultdict(list)
    for path in step.rglob("alerts.json.gz"):
        for line in iter_lines(path):
            alert = json.loads(line)
            if "suricata" in alert["rule"].get("groups", []):
                continue
            out[alert.get("full_log", "")].append(alert["rule"]["id"])
    return out


def target_logs(step: Path):
    for path in sorted(step.rglob("*.gz")):
        rel = path.relative_to(step)
        if rel.parts[0] in ("attacker", "wazuh"):
            continue
        if any(k in path.name for k in LOG_KINDS):
            yield path


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--order", default="level0_first")
    ap.add_argument("--show", type=int, default=15)
    ap.add_argument("--freq-offset", type=int, default=2)
    args = ap.parse_args()

    agree = Counter()          # (tür, sonuç) → sayı
    mismatches = Counter()     # (wazuh, motor, örnek) → sayı
    examples: dict[tuple, str] = {}

    for step in sorted(STEPS.iterdir()):
        alerts = wazuh_alerts(step)
        if not alerts:
            continue
        for log in target_logs(step):
            lines = list(iter_lines(log))
            if not any(l in alerts for l in lines):
                continue  # bu dosya Wazuh tarafından izlenmiyor
            kind = next(k for k in LOG_KINDS if k in log.name)
            engine = RuleEngine.from_dirs(ROOT / "data/raw/rules", ROOT / "data/raw/decoders",
                                          order=args.order, frequency_offset=args.freq_offset)
            pending = {l: list(ids) for l, ids in alerts.items()}
            for line in lines:
                res = engine.evaluate(line)
                got = str(res.rule_id) if res.alerted else "-"
                want = pending[line].pop(0) if pending.get(line) else "-"
                if want == "-":
                    agree[(kind, "sessiz", got == "-")] += 1
                else:
                    agree[(kind, "alert", got == want)] += 1
                if got != want:
                    key = (kind, want, got)
                    mismatches[key] += 1
                    examples.setdefault(key, line[:150])

    print(f"Sıralama: {args.order} | frequency_offset: {args.freq_offset}\n")
    print(f"{'log':12} {'Wazuh':8} {'uyuşan':>9} {'toplam':>9} {'oran':>7}")
    for kind in LOG_KINDS:
        for what in ("alert", "sessiz"):
            ok, bad = agree[(kind, what, True)], agree[(kind, what, False)]
            if ok + bad:
                print(f"{kind:12} {what:8} {ok:>9,} {ok + bad:>9,} {ok / (ok + bad):>7.1%}")
    # Web logunda Wazuh'un "sessiz" kaldığı satırların çoğu aslında kaybolmuş olaylar:
    # saldırı sırasında ajanın kuyruğu doldu (Wazuh kuralı 203: "Events may be lost").
    reliable = {k: v for k, v in agree.items() if (k[0], k[1]) != ("access.log", "sessiz")}
    total_ok = sum(v for (k, w, ok), v in reliable.items() if ok)
    total = sum(reliable.values())
    print(f"\nTOPLAM satır uyumu (web 'sessiz' hariç): {total_ok:,}/{total:,} = {total_ok / total:.2%}")
    print("Not: web logunda Wazuh'un sessiz kaldığı satırların çoğu ajan kuyruğu dolduğu için kaybolmuş olaylar.")

    print(f"\nEn sık uyuşmazlıklar (log, Wazuh kuralı, motor kuralı):")
    for (kind, want, got), n in mismatches.most_common(args.show):
        print(f"  {n:>7,}  {kind:10} wazuh={want:6} motor={got:6} | {examples[(kind, want, got)]}")


if __name__ == "__main__":
    main()
