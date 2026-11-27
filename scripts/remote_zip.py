"""Uzaktaki büyük bir zip'in tamamını indirmeden içinden dosya çekme.

Nasıl çalışır?
    Zip dosyası, içindeki dosyaların listesini ("central directory") dosyanın
    SONUNDA tutar ve her dosyanın zip içinde hangi bayttan başladığını yazar.
    HTTP "Range" başlığı ile bir dosyanın sadece istediğimiz bayt aralığını
    indirebiliyoruz. Python'un zipfile modülüne "seek" ve "read" yapabilen
    sahte bir dosya nesnesi verirsek, zipfile sadece ihtiyaç duyduğu
    parçaları ister: önce sondaki listeyi, sonra seçtiğimiz dosyaları.

download_ait.py tarafından kullanılır.
"""

from __future__ import annotations

import gzip
import http.client
import io
import sys
import time
import zipfile
from pathlib import Path
from urllib.request import Request, urlopen

# Her HTTP isteğinde en az bu kadar bayt okunur. Küçük tutmak gereksiz indirmeyi azaltır.
BUFFER = 256 * 1024
# Bağlantı koparsa kaç kez yeniden denensin
RETRIES = 5


class HttpRangeFile(io.RawIOBase):
    """Uzaktaki dosyayı HTTP Range istekleriyle okunabilir/seek edilebilir yapar."""

    def __init__(self, url: str):
        self.url = url
        self.pos = 0
        self.bytes_fetched = 0
        with urlopen(Request(url, method="HEAD"), timeout=30) as resp:
            self.size = int(resp.headers["Content-Length"])

    def seekable(self) -> bool:
        return True

    def readable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            self.pos = offset
        elif whence == io.SEEK_CUR:
            self.pos += offset
        elif whence == io.SEEK_END:
            self.pos = self.size + offset
        return self.pos

    def read(self, n: int = -1) -> bytes:
        if self.pos >= self.size:
            return b""
        end = self.size - 1 if n is None or n < 0 else min(self.pos + n, self.size) - 1
        req = Request(self.url, headers={"Range": f"bytes={self.pos}-{end}"})
        for attempt in range(RETRIES):
            try:
                with urlopen(req, timeout=120) as resp:
                    if resp.status != 206:
                        raise RuntimeError("Sunucu parçalı indirmeyi desteklemiyor (HTTP 206 gelmedi)")
                    data = resp.read()
                break
            except (OSError, http.client.HTTPException) as exc:
                # Bağlantı yarıda kopabilir; aynı aralığı biraz bekleyip yeniden iste
                if attempt == RETRIES - 1:
                    raise
                print(f"  (bağlantı hatası: {exc.__class__.__name__}, yeniden deneniyor...)", file=sys.stderr)
                time.sleep(2 ** attempt)
        self.pos += len(data)
        self.bytes_fetched += len(data)
        return data

    def readinto(self, buffer) -> int:
        # io.BufferedReader veriyi bu metotla ister
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def open_remote_zip(url: str) -> tuple[zipfile.ZipFile, HttpRangeFile]:
    remote = HttpRangeFile(url)
    # Tampon: zipfile çok sayıda küçük okuma yapar, her biri ayrı HTTP isteği olmasın
    return zipfile.ZipFile(io.BufferedReader(remote, buffer_size=BUFFER)), remote


def extract_members(zf: zipfile.ZipFile, infos: list[zipfile.ZipInfo], dest: Path) -> None:
    """Seçilen dosyaları çıkarır ve diske '<ad>.gz' olarak sıkıştırıp yazar."""
    dest = dest.resolve()
    for info in infos:
        target = (dest / (info.filename + ".gz")).resolve()
        if not target.is_relative_to(dest):  # zip içinde "../" ile kaçma girişimi
            raise RuntimeError(f"Güvensiz yol: {info.filename}")
        if target.exists():
            print(f"  zaten var: {info.filename}")
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        # Önce geçici dosyaya yaz, bitince adını değiştir: yarıda kesilirse
        # bozuk bir dosya "zaten var" sanılmasın.
        tmp = target.with_name(target.name + ".part")
        with zf.open(info) as src, gzip.open(tmp, "wb", compresslevel=6) as out:
            while chunk := src.read(1024 * 1024):
                out.write(chunk)
        tmp.rename(target)
        print(f"  çıkarıldı: {info.filename} ({human(info.file_size)} → diskte {human(target.stat().st_size)})")
