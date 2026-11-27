"""Wazuh kural ve decoder dosyalarını indirir.

Kullanım:
    uv run python scripts/download_rules.py

İndirilenler data/raw/rules/ ve data/raw/decoders/ altına konur (git'e eklenmez).
"""

from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"

# Wazuh sürümünü sabitliyoruz: kurallar sürümden sürüme değişebilir,
# sonuçlarımızın tekrarlanabilir olması için hep aynı sürümü kullanıyoruz.
WAZUH_VERSION = "v4.9.2"
WAZUH_BASE = f"https://raw.githubusercontent.com/wazuh/wazuh/{WAZUH_VERSION}/ruleset"
WAZUH_RULE_FILES = [
    "0010-rules_config.xml",  # en temel "kök" kurallar (level 0, gruplar)
    "0020-syslog_rules.xml",  # genel syslog kuralları
    "0085-pam_rules.xml",     # PAM (Linux kimlik doğrulama) kuralları
    "0095-sshd_rules.xml",    # SSH sunucu kuralları
    "0145-wordpress_rules.xml",   # WordPress'e özel kurallar
    "0245-web_rules.xml",         # genel web erişim logu kuralları (31100+)
    "0250-apache_rules.xml",      # Apache hata logu kuralları
    "0270-web_appsec_rules.xml",  # web uygulama saldırıları (SQLi, XSS, shell...)
]

# Decoder'lar logu alanlara ayırır (kaynak IP, kullanıcı, URL, durum kodu...).
# Kurallar bu alanlara bakar; eşleştirme motoru bunları da çalıştırır.
WAZUH_DECODER_FILES = [
    "0025-apache_decoders.xml",
    "0205-pam_decoders.xml",
    "0310-ssh_decoders.xml",
    "0315-su_decoders.xml",
    "0320-sudo_decoders.xml",
    "0350-unix_decoders.xml",
    "0375-web-accesslog_decoders.xml",
]


def download(url: str, dest: Path) -> None:
    if dest.exists():
        print(f"  zaten var: {dest.relative_to(ROOT)}")
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    with urlopen(url, timeout=30) as resp:
        data = resp.read()
    dest.write_bytes(data)
    print(f"  indirildi: {dest.relative_to(ROOT)} ({len(data) / 1024:.1f} KB)")


def main() -> None:
    print(f"Wazuh kuralları ({WAZUH_VERSION}):")
    for name in WAZUH_RULE_FILES:
        download(f"{WAZUH_BASE}/rules/{name}", RAW / "rules" / name)
    print(f"Wazuh decoder'ları ({WAZUH_VERSION}):")
    for name in WAZUH_DECODER_FILES:
        download(f"{WAZUH_BASE}/decoders/{name}", RAW / "decoders" / name)


if __name__ == "__main__":
    main()
