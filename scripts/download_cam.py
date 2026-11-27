"""CAM-LDS (Cyber Attack Manifestations) veri setinden saldırı adımlarını çeker.

81 MITRE ATT&CK tekniği, 883 saldırı adımı. Her adım klasöründe:
  - o adımın ürettiği loglar (auth, audit, Apache, syslog ...)
  - attacker/logs/attackmate.json : adımın MITRE tekniği (etiket)
  - <host>/logs/.../alerts.json    : Wazuh'un o adım için ürettiği alert'ler

214 MB'lık manifestations_filtered.zip'ten yalnızca steps/ klasörü alınır
(techniques/ ve sequences/ aynı logların başka gruplanmış kopyaları).
~28 MB indirme, diske gzip'li yazılır.

Kullanım:
    uv run python scripts/download_cam.py

Lisans: CC BY 4.0 — https://zenodo.org/records/18861762
"""

from pathlib import Path

from remote_zip import extract_members, human, open_remote_zip

ROOT = Path(__file__).resolve().parent.parent
DEST = ROOT / "data" / "raw" / "cam"
URL = "https://zenodo.org/records/18861762/files/manifestations_filtered.zip?download=1"


def main() -> None:
    zf, remote = open_remote_zip(URL)
    steps = [i for i in zf.infolist()
             if not i.is_dir() and i.filename.startswith("manifestations_filtered/steps/")]
    print(f"{len(steps)} dosya | indirilecek ~{human(sum(i.compress_size for i in steps))}")
    extract_members(zf, steps, DEST)
    print(f"Toplam indirilen: {human(remote.bytes_fetched)}")


if __name__ == "__main__":
    main()
