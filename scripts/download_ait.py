"""AIT Log Data Set V2.0'dan etiketli logları ve normal trafik loglarını çeker.

Her senaryo zip'i 7-27 GB. remote_zip.py sayesinde zip'in tamamını indirmeden
yalnızca seçtiğimiz dosyaları alıyoruz:

  1. labels/ altındaki etiket dosyaları (hangi satır hangi saldırı)
  2. Bu etiketlerin ait olduğu log dosyaları; sadece kullandığımız kaynaklar:
     DNS (dnsmasq), web (Apache access/error), auth.log, audit.log
  3. Etiketi OLMAYAN (saldırının dokunmadığı) web, auth ve syslog dosyaları:
     ANN'in "normal"i öğrenmesi için. Saldırı zaman aralığındaki satırlar
     okurken ayrıca atılır (bkz. rulelens.dataset).

Disk tasarrufu için her şey diske '<dosya>.gz' olarak yazılır. Okurken
rulelens.data.open_text() ile şeffaf biçimde açılır (açılmış hali ~10-15 kat büyük).

Kullanım:
    uv run python scripts/download_ait.py --dry-run     # sadece ne indirileceğini ve boyutunu göster
    uv run python scripts/download_ait.py               # 8 senaryonun hepsi
    uv run python scripts/download_ait.py fox santos    # seçilen senaryolar

Veri seti lisansı: CC BY-NC-SA 4.0 — https://zenodo.org/records/5789064
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from remote_zip import extract_members, human, open_remote_zip

ROOT = Path(__file__).resolve().parent.parent
DEST = ROOT / "data" / "raw" / "ait"
ZENODO = "https://zenodo.org/records/5789064/files/{scenario}.zip?download=1"

SCENARIOS = [
    "fox", "harrison", "russellmitchell", "santos",
    "shaw", "wardbeck", "wheeler", "wilson",
]

# Etiketli log dosyalarından hangilerini kullanıyoruz? (labels/ sonrası yol)
USED_SOURCES = re.compile(
    r"/logs/("
    r"dnsmasq\.log"                    # DNS: dns_scan, dnsteal (veri sızdırma)
    r"|apache2/.*-(access|error)\.log" # web: dirb, wpscan, webshell
    r"|auth\.log"                      # su / sudo
    r"|audit/audit\.log"               # yetki yükseltme (audit)
    r")(\.\d+)?$"
)

# Normal trafik için alınan etiketsiz dosyalar (gather/ sonrası yol)
NORMAL_SOURCES = re.compile(
    r"^gather/[^/]+/logs/(?:.*/)?"
    r"(auth\.log|syslog|messages|[^/]*access\.log|[^/]*error\.log)(\.\d+)?$"
)


def plan(zf) -> tuple[list, list, list]:
    """Zip'ten çekilecek etiket ve log dosyalarını seçer."""
    infos = {i.filename: i for i in zf.infolist() if not i.is_dir()}
    labels = [i for name, i in infos.items() if name.startswith("labels/")]
    logs = []
    for lab in labels:
        if not USED_SOURCES.search(lab.filename):
            continue
        log_name = "gather/" + lab.filename.removeprefix("labels/")
        if log_name in infos:
            logs.append(infos[log_name])
        else:
            print(f"  ! etiketi var ama logu yok: {log_name}")
    labeled = {"gather/" + lab.filename.removeprefix("labels/") for lab in labels}
    normal = [i for name, i in infos.items()
              if NORMAL_SOURCES.match(name) and name not in labeled and i.file_size > 0]
    return labels, logs, normal


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("scenarios", nargs="*", help=f"varsayılan: hepsi ({', '.join(SCENARIOS)})")
    ap.add_argument("--dry-run", action="store_true", help="sadece plan ve boyutları göster")
    args = ap.parse_args()
    args.scenarios = args.scenarios or SCENARIOS
    unknown = set(args.scenarios) - set(SCENARIOS)
    if unknown:
        ap.error(f"bilinmeyen senaryo: {', '.join(sorted(unknown))}")

    total_raw = total_zip = 0
    for scenario in args.scenarios:
        print(f"== {scenario}")
        zf, remote = open_remote_zip(ZENODO.format(scenario=scenario))
        labels, logs, normal = plan(zf)
        chosen = labels + logs + normal
        raw = sum(i.file_size for i in chosen)
        zipped = sum(i.compress_size for i in chosen)
        total_raw += raw
        total_zip += zipped
        print(f"  {len(labels)} etiket + {len(logs)} etiketli log + {len(normal)} normal log | "
              f"indirilecek ~{human(zipped)} | açılmış {human(raw)}")
        for i in logs:
            print(f"    {human(i.file_size):>10}  {i.filename}")
        if not args.dry_run:
            extract_members(zf, chosen, DEST / scenario)
            print(f"  bu senaryo için indirilen: {human(remote.bytes_fetched)}")

    print(f"\nTOPLAM: indirilecek ~{human(total_zip)} | açılmış {human(total_raw)}")


if __name__ == "__main__":
    main()
