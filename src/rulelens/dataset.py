"""ANN için etiketli log satırları: AIT-LDS (normal + saldırı) ve CAM-LDS (saldırı).

Her satır bir ``Sample``: metin, etiket (0 normal / 1 saldırı), log türü,
kaynak veri seti ve grup (senaryo). Train/test bölmesi gruplara göre yapılır;
aynı saldırı oturumunun satırları hem eğitimde hem testte olmasın diye.

Maskeleme: modelin "saldırı nedir" yerine "hangi veri setinden geliyor"u
öğrenmesini engellemek için zaman damgası, makine adı, IP, sayı ve alan adı
gibi ortama özgü parçalar silinir.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from rulelens.data import iter_lines, load_ait_labels

ROOT = Path(__file__).resolve().parents[2]
AIT_DIR = ROOT / "data" / "raw" / "ait"
CAM_STEPS = ROOT / "data" / "raw" / "cam" / "manifestations_filtered" / "steps"

# Kural yazabildiğimiz (motorun desteklediği) log türleri
KINDS = ("access.log", "error.log", "auth.log", "syslog")

# AIT senaryolarının simülasyon ve saldırı zamanları (UTC), Zenodo açıklamasından:
# https://zenodo.org/records/5789064 — (sim başı, sim sonu, saldırı başı, saldırı sonu)
AIT_TIMES = {
    "fox":             ("2022-01-15 00:00", "2022-01-20 00:00", "2022-01-18 11:59", "2022-01-18 13:15"),
    "harrison":        ("2022-02-04 00:00", "2022-02-09 00:00", "2022-02-08 07:07", "2022-02-08 08:38"),
    "russellmitchell": ("2022-01-21 00:00", "2022-01-25 00:00", "2022-01-24 03:01", "2022-01-24 04:39"),
    "santos":          ("2022-01-14 00:00", "2022-01-18 00:00", "2022-01-17 11:15", "2022-01-17 11:59"),
    "shaw":            ("2022-01-25 00:00", "2022-01-31 00:00", "2022-01-29 14:37", "2022-01-29 15:21"),
    "wardbeck":        ("2022-01-19 00:00", "2022-01-24 00:00", "2022-01-23 12:10", "2022-01-23 12:56"),
    "wheeler":         ("2022-01-26 00:00", "2022-01-31 00:00", "2022-01-30 07:35", "2022-01-30 17:53"),
    "wilson":          ("2022-02-03 00:00", "2022-02-09 00:00", "2022-02-07 10:57", "2022-02-07 11:49"),
}
# Etiketsiz dosyalarda saldırı penceresinin iki yanından da atılacak güvenlik payı
ATTACK_MARGIN = timedelta(hours=1)


@dataclass(frozen=True)
class Sample:
    text: str        # ham satır
    label: int       # 0 normal, 1 saldırı
    kind: str        # access.log / error.log / auth.log / syslog
    dataset: str     # ait / cam
    group: str       # senaryo: "ait:fox", "cam:3"


def log_kind(path: Path) -> str | None:
    name = path.name.removesuffix(".gz")
    if "access.log" in name:
        return "access.log"
    if "error.log" in name:
        return "error.log"
    if name.startswith("auth.log"):
        return "auth.log"
    if name.startswith(("syslog", "messages", "daemon.log")):
        return "syslog"
    return None


# --- maskeleme ---------------------------------------------------------------

_SUBS = [
    # Apache "vhost_combined" ön eki: "site.com:443 10.0.0.1 - - [...]" → "10.0.0.1 - - [...]"
    (re.compile(r"^\S+:\d+ (?=\S+ \S+ \S+ \[)"), ""),
    # syslog başlığı: "Dec  5 14:10:38 host prog[123]: " → "prog: "
    (re.compile(r"^(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ ([^\s\[:]+)(?:\[\d+\])?:"), r"\1:"),
    # Apache zaman damgaları
    (re.compile(r"\[\d{1,2}/\w{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}\]"), "[TS]"),
    (re.compile(r"\[\w{3} \w{3} \d\d \d\d:\d\d:\d\d(?:\.\d+)? \d{4}\]"), "[TS]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), "IP"),
    (re.compile(r"\b[0-9a-f]{12,}\b", re.I), "HEX"),
    (re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|org|net|info|biz|io|local|lan)\b", re.I), "DOMAIN"),
    (re.compile(r"\d+"), "0"),
]


# Apache erişim logu (combined / vhost_combined): sadece isteğin kendisini tutarız.
_ACCESS = re.compile(r'^(?:\S+:\d+ )?\S+ \S+ \S+ \[[^\]]+\] "(\S+) (\S+)(?: [^"]*)?" (\d{3}) ')
# Apache hata logundaki "referer: ..." eki
_REFERER = re.compile(r",? referer: \S+")


def _mask_text(text: str) -> str:
    for rx, repl in _SUBS:
        text = rx.sub(repl, text)
    return text


def mask(text: str) -> str:
    """Satırı ortamdan bağımsız hale getirir.

    Web erişim satırı "METOT URL DURUM" biçimine indirgenir: IP, zaman, yanıt
    boyutu, Referer ve User-Agent atılır. User-Agent özellikle tehlikeli: eğitim
    verisindeki simüle kullanıcıların hepsi aynı birkaç Linux tarayıcısını
    kullandığı için model "tanımadığım tarayıcı = saldırı" diye ezberliyordu.
    """
    if m := _ACCESS.match(text):
        method, url, status = m.groups()
        return f"{method} {_mask_text(url)} {status}"
    return _mask_text(_REFERER.sub("", text))


# --- zaman ------------------------------------------------------------------

_APACHE_TS = re.compile(r"\[(\d{1,2}/\w{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]")
_ERROR_TS = re.compile(r"^\[\w{3} (\w{3} \d\d \d\d:\d\d:\d\d)(?:\.\d+)? (\d{4})\]")
_SYSLOG_TS = re.compile(r"^(\w{3} [ \d]\d \d\d:\d\d:\d\d) ")
_ISO_TS = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)")


def line_time(text: str, year: int) -> datetime | None:
    """Satırın zamanını (UTC) bulur; bulamazsa None."""
    try:
        if m := _APACHE_TS.search(text):
            return datetime.strptime(m[1], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
        if m := _ERROR_TS.match(text):
            return datetime.strptime(f"{m[1]} {m[2]}", "%b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
        if m := _ISO_TS.match(text):
            return datetime.fromisoformat(m[1]).replace(tzinfo=timezone.utc)
        if m := _SYSLOG_TS.match(text):
            return datetime.strptime(f"{year} {m[1]}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return None


def _utc(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc)


def is_clean_normal(text: str, scenario: str) -> bool:
    """Etiketsiz bir satır güvenle 'normal' sayılabilir mi?

    Simülasyon süresi içinde olmalı (öncesi/sonrası kurulum logu) ve saldırı
    penceresinin ±1 saat dışında olmalı (etiketlenmemiş saldırı izi kalmasın).
    """
    sim_start, sim_end, atk_start, atk_end = map(_utc, AIT_TIMES[scenario])
    t = line_time(text, sim_start.year)
    if t is None or not (sim_start <= t < sim_end):
        return False
    return not (atk_start - ATTACK_MARGIN <= t <= atk_end + ATTACK_MARGIN)


# --- okuyucular --------------------------------------------------------------

def iter_ait(kinds=KINDS) -> Iterator[Sample]:
    for scenario in sorted(p for p in AIT_DIR.iterdir() if p.is_dir()):
        group = f"ait:{scenario.name}"
        for log in sorted((scenario / "gather").rglob("*.gz")):
            kind = log_kind(log)
            if kind not in kinds:
                continue
            rel = log.relative_to(scenario / "gather").with_suffix("")
            try:
                labels = load_ait_labels(scenario / "labels" / rel)
            except FileNotFoundError:
                labels = None  # etiketsiz dosya: saldırının dokunmadığı makine/dosya
            for i, line in enumerate(iter_lines(log), 1):
                if labels is not None:
                    yield Sample(line, int(i in labels), kind, "ait", group)
                elif is_clean_normal(line, scenario.name):
                    yield Sample(line, 0, kind, "ait", group)


def iter_cam(kinds=KINDS) -> Iterator[Sample]:
    for step in sorted(CAM_STEPS.iterdir()):
        scenario = re.match(r"\d+", step.name).group()  # "1_sudo_sshkey-5", "4-13" → senaryo no
        for log in sorted(step.rglob("*.gz")):
            if log.relative_to(step).parts[0] in ("attacker", "wazuh"):
                continue
            kind = log_kind(log)
            if kind not in kinds:
                continue
            for line in iter_lines(log):
                if line.strip():
                    yield Sample(line, 1, kind, "cam", f"cam:{scenario}")


def iter_all(kinds=KINDS) -> Iterator[Sample]:
    yield from iter_ait(kinds)
    yield from iter_cam(kinds)
