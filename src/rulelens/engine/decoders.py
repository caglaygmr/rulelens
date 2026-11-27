"""Wazuh decoder'larını çalıştırır: ham log satırı → alanlara ayrılmış olay.

İki aşama:
1. **Ön çözümleme (pre-decoding):** syslog başlığı varsa zaman, makine adı ve
   program adı ayrılır; geriye kalan mesaj ``log`` olur. Başlık yoksa
   ``log`` satırın tamamıdır (örn. Apache erişim logu).
2. **Decoder'lar:** ebeveynsiz decoder'lar sırayla denenir, ilk eşleşen
   seçilir. Sonra onun çocukları denenir; ilk eşleşen çocuğun adını taşıyan
   tüm "kardeş" decoder'lar da sırayla çalışıp alan çıkarır.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from rulelens.engine.osregex import Pattern, compile_pattern
from rulelens.rules.parser import read_wazuh_xml

# Syslog başlığı: "Dec  5 14:10:38 host prog[123]: mesaj" veya ISO 8601 zaman damgası
_SYSLOG_HEADER = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d"
    r"|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)"
    r" (?P<host>\S+) (?P<prog>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?: ?(?P<msg>.*)$",
    re.DOTALL,
)

# Decoder'ın "order" listesindeki standart alan adları ve Wazuh'taki karşılıkları
_FIELD_ALIASES = {"user": "dstuser"}


@dataclass
class Event:
    full_log: str
    log: str
    program_name: str | None = None
    hostname: str | None = None
    timestamp: str | None = None
    decoder: str | None = None
    decoder_type: str = "syslog"
    fields: dict[str, str] = field(default_factory=dict)


@dataclass
class Decoder:
    name: str
    parent: str | None = None
    type: str | None = None
    program_name: Pattern | None = None
    prematch: Pattern | None = None
    prematch_offset: str | None = None
    regex: Pattern | None = None
    regex_offset: str | None = None
    order: list[str] = field(default_factory=list)
    children: list[Decoder] = field(default_factory=list)


def predecode(line: str) -> Event:
    m = _SYSLOG_HEADER.match(line)
    if not m:
        return Event(full_log=line, log=line)
    return Event(full_log=line, log=m["msg"], program_name=m["prog"],
                 hostname=m["host"], timestamp=m["ts"])


def _merge(elem: ET.Element, tag: str) -> tuple[str, dict[str, str]] | None:
    """Tekrarlanan etiketleri birleştirir; özellikler son etiketten alınır."""
    nodes = elem.findall(tag)
    if not nodes:
        return None
    return "".join((n.text or "") for n in nodes), dict(nodes[-1].attrib)


def _parse_decoder(elem: ET.Element) -> Decoder:
    dec = Decoder(name=elem.get("name"))
    if (p := elem.find("parent")) is not None:
        dec.parent = (p.text or "").strip()
    if (t := elem.find("type")) is not None:
        dec.type = (t.text or "").strip()
    if merged := _merge(elem, "program_name"):
        text, attrs = merged
        # Boş <program_name/>: program adına koşul koymaz
        dec.program_name = compile_pattern(text, attrs.get("type", "osmatch")) if text else None
    if merged := _merge(elem, "prematch"):
        text, attrs = merged
        dec.prematch = compile_pattern(text, attrs.get("type", "osregex"))
        dec.prematch_offset = attrs.get("offset")
    if merged := _merge(elem, "regex"):
        text, attrs = merged
        dec.regex = compile_pattern(text, attrs.get("type", "osregex"))
        dec.regex_offset = attrs.get("offset")
    if (o := elem.find("order")) is not None:
        dec.order = [f.strip() for f in (o.text or "").split(",") if f.strip()]
    return dec


def _search_from(pattern: Pattern, text: str, start: int):
    m = pattern.search(text[start:])
    return (m, start + m.end) if m else (None, start)


class DecoderSet:
    def __init__(self, decoders: list[Decoder]):
        by_name: dict[str, Decoder] = {}
        self.roots: list[Decoder] = []
        for dec in decoders:
            if dec.parent is None:
                self.roots.append(dec)
                by_name.setdefault(dec.name, dec)
        for dec in decoders:
            if dec.parent is not None:
                for root in self.roots:
                    if root.name == dec.parent:
                        root.children.append(dec)

    @classmethod
    def load(cls, directory: Path) -> DecoderSet:
        decoders = []
        for path in sorted(Path(directory).glob("*.xml")):
            decoders.extend(_parse_decoder(e) for e in read_wazuh_xml(path).iter("decoder"))
        return cls(decoders)

    def _root_matches(self, dec: Decoder, ev: Event) -> int | None:
        """Ebeveyn decoder eşleşirse prematch'in bittiği konumu döndürür."""
        if dec.program_name is None and dec.prematch is None:
            return None
        if dec.program_name is not None:
            if not ev.program_name or not dec.program_name.search(ev.program_name):
                return None
        if dec.prematch is not None:
            m = dec.prematch.search(ev.log)
            return m.end if m else None
        return 0

    @staticmethod
    def _assign(ev: Event, dec: Decoder, groups: tuple[str, ...]) -> None:
        for name, value in zip(dec.order, groups):
            ev.fields[_FIELD_ALIASES.get(name, name)] = value

    def decode(self, line: str) -> Event:
        ev = predecode(line)
        for root in self.roots:
            parent_end = self._root_matches(root, ev)
            if parent_end is None:
                continue
            ev.decoder = root.name
            ev.decoder_type = root.type or "syslog"
            last_end = parent_end
            if root.regex is not None:
                start = parent_end if root.regex_offset == "after_prematch" else 0
                m, end = _search_from(root.regex, ev.log, start)
                if m:
                    self._assign(ev, root, m.groups)
                    last_end = end
            self._decode_children(ev, root, parent_end, last_end)
            return ev
        return ev

    def _decode_children(self, ev: Event, root: Decoder, parent_end: int, last_end: int) -> None:
        selected: str | None = None
        for child in root.children:
            if selected is not None and child.name != selected:
                continue
            pm_end = 0
            if child.prematch is not None:
                start = parent_end if child.prematch_offset == "after_parent" else 0
                m, pm_end = _search_from(child.prematch, ev.log, start)
                if not m:
                    continue
            if child.regex is not None:
                start = {"after_parent": parent_end, "after_prematch": pm_end,
                         "after_regex": last_end}.get(child.regex_offset, 0)
                m, end = _search_from(child.regex, ev.log, start)
                if not m:
                    if selected is None and child.prematch is None:
                        continue  # bu çocuk seçilmedi, sıradakine bak
                    selected = selected or child.name
                    continue
                self._assign(ev, child, m.groups)
                last_end = end
            selected = selected or child.name
