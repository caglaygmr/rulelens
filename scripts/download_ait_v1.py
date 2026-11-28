"""AIT Log Data Set V1.1'den bağımsız test verisini çeker (~15 MB).

Eğitimde HİÇ kullanılmaz; modelin farklı bir ortamda çalışıp çalışmadığını
ölçmek içindir. Eğitim verisinden farkı: Horde Webmail + OkayCMS, Debian 9,
2020; saldırılar nmap, nikto, smtp-user-enum, hydra, Horde exploit
(CVE-2019-9858), Exim yetki yükseltme (CVE-2019-10149), çerezle webshell
(CVE-2019-16885).

Kullanım:
    uv run python scripts/download_ait_v1.py

Lisans: CC BY-NC-SA 4.0 — https://zenodo.org/records/3723082
"""

import re
from pathlib import Path

from remote_zip import extract_members, human, open_remote_zip

ROOT = Path(__file__).resolve().parent.parent
DEST = ROOT / "data" / "raw" / "ait_v1"
URL = "https://zenodo.org/api/records/4264796/files/AIT-LDS-v1_1.zip/content"

# Web sunucularının logları ve etiketleri (kullanıcı makineleri hariç)
WANTED = re.compile(r"^(data|labels)/mail\.\w+\.com/(apache2/.*-(access|error)\.log|auth\.log|syslog|messages)$")


def main() -> None:
    zf, remote = open_remote_zip(URL)
    chosen = [i for i in zf.infolist() if not i.is_dir() and WANTED.match(i.filename)]
    print(f"{len(chosen)} dosya | indirilecek ~{human(sum(i.compress_size for i in chosen))}")
    extract_members(zf, chosen, DEST)
    print(f"Toplam indirilen: {human(remote.bytes_fetched)}")


if __name__ == "__main__":
    main()
