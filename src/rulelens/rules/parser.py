"""Wazuh kural XML dosyalarını Python nesnelerine çevirir.

Wazuh kural dosyaları tek bir kök elemana sahip olmadığı için (birden çok
<group> ve yorum içerirler) standart XML olarak doğrudan okunamaz. Bu yüzden
dosya içeriğini sahte bir <root> etiketiyle sarıp öyle parse ediyoruz.

Kullanım:
    uv run python -m rulelens.rules data/raw/rules
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

# Bir kuralın "hangi loglara uyacağını" belirleyen etiketler (kuralın KOŞULLARI).
CONDITION_TAGS = {
    "match", "regex", "program_name", "hostname", "user", "status",
    "field", "srcip", "dstip", "srcport", "dstport", "url", "action", "id",
    "extra_data", "data", "system_name", "protocol", "location",
}

# Değeri olmayan, sadece varlığıyla anlam taşıyan bayraklar.
FLAG_TAGS = {
    "same_source_ip", "same_srcip", "same_user", "same_srcuser", "same_dstuser",
    "same_id", "same_location", "same_dstip", "same_srcport", "same_dstport",
    "same_protocol", "same_action", "same_url", "same_field",
    "different_srcip", "different_url", "if_fts", "check_diff",
}

# Analizi etkilemeyen, bilgi amaçlı etiketler.
INFO_TAGS = {"description", "group", "mitre", "info", "options"}

_VAR_RE = re.compile(r"\$(\w+)")


@dataclass
class Condition:
    """Kuralın tek bir koşulu, örn. <match>Invalid user</match>.

    Aynı etiket bir kuralda birden çok kez yazılırsa Wazuh değerleri
    BİRLEŞTİRİR (concatenation) ve özellikleri son etiketten alır.
    """

    tag: str
    value: str
    negate: bool = False
    attrs: dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> str:
        # <field name="x"> koşulları alan adına göre ayrı tutulur
        return f"field:{self.attrs['name']}" if self.tag == "field" else self.tag


@dataclass
class Rule:
    id: int
    level: int
    description: str
    source_file: str
    groups: list[str] = field(default_factory=list)
    # Ebeveyn bağlantıları: "bu kural ancak şu kural tetiklendiyse çalışır"
    if_sid: list[int] = field(default_factory=list)
    if_matched_sid: list[int] = field(default_factory=list)
    if_group: list[str] = field(default_factory=list)
    if_matched_group: list[str] = field(default_factory=list)
    decoded_as: str | None = None
    category: str | None = None
    conditions: list[Condition] = field(default_factory=list)
    # Korelasyon: "timeframe saniye içinde frequency kez olursa"
    frequency: int | None = None
    timeframe: int | None = None
    ignore: int | None = None
    # Log bu uzunluğu aşarsa eşleşir (örn. "URL çok uzun" kuralı)
    maxsize: int | None = None
    # Wazuh'un C koduna gömülü küçük kontroller (örn. is_simple_http_request)
    compiled_rule: str | None = None
    flags: list[str] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)
    noalert: bool = False
    # Motorumuzun henüz desteklemediği etiketler (örn. <list>, <time>)
    unsupported: list[str] = field(default_factory=list)

    @property
    def parents(self) -> list[int]:
        return self.if_sid + self.if_matched_sid

    @property
    def is_correlation(self) -> bool:
        """Tek bir loga değil, bir zaman penceresindeki log sayısına bakan kural mı?"""
        return self.frequency is not None


def _split_csv(text: str | None) -> list[str]:
    if not text:
        return []
    return [p.strip() for p in text.replace(" ", ",").split(",") if p.strip()]


def _int_attr(elem: ET.Element, name: str) -> int | None:
    value = elem.get(name)
    return int(value) if value else None


def _parse_rule(elem: ET.Element, group_names: list[str], source_file: str,
                variables: dict[str, str]) -> Rule:
    rule = Rule(
        id=int(elem.get("id")),
        level=int(elem.get("level", 0)),
        description="",
        source_file=source_file,
        groups=list(group_names),
        noalert=elem.get("noalert") == "1",
        frequency=_int_attr(elem, "frequency"),
        timeframe=_int_attr(elem, "timeframe"),
        ignore=_int_attr(elem, "ignore"),
        maxsize=_int_attr(elem, "maxsize"),
    )
    merged: dict[str, Condition] = {}

    for child in elem:
        tag = child.tag
        text = (child.text or "").strip()

        if tag == "description":
            rule.description = text
        elif tag == "group":
            rule.groups.extend(_split_csv(text))
        elif tag == "if_sid":
            rule.if_sid.extend(int(x) for x in _split_csv(text))
        elif tag == "if_matched_sid":
            rule.if_matched_sid.extend(int(x) for x in _split_csv(text))
        elif tag == "if_group":
            rule.if_group.extend(_split_csv(text))
        elif tag == "if_matched_group":
            rule.if_matched_group.extend(_split_csv(text))
        elif tag == "decoded_as":
            rule.decoded_as = text
        elif tag == "category":
            rule.category = text
        elif tag == "compiled_rule":
            rule.compiled_rule = text
        elif tag == "mitre":
            rule.mitre.extend((m.text or "").strip() for m in child if m.tag == "id")
        elif tag in FLAG_TAGS:
            rule.flags.append(tag)
        elif tag in CONDITION_TAGS:
            text = _VAR_RE.sub(lambda m: variables.get(m.group(1), m.group(0)), text)
            attrs = dict(child.attrib)
            negate = attrs.pop("negate", "no") == "yes"
            cond = Condition(tag, text, negate, attrs)
            if cond.key in merged:
                prev = merged[cond.key]
                prev.value += text
                prev.negate, prev.attrs = negate, attrs
            else:
                merged[cond.key] = cond
                rule.conditions.append(cond)
        elif tag not in INFO_TAGS:
            rule.unsupported.append(tag)

    return rule


_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)


def read_wazuh_xml(path: Path) -> ET.Element:
    """Wazuh XML dosyasını okur.

    Wazuh dosyaları standart XML'den esnektir: tek kök eleman yoktur ve
    yorumların içinde '--' geçebilir. Yorumları atıp içeriği <root> ile sarıyoruz.
    """
    raw = _COMMENT_RE.sub("", Path(path).read_text(encoding="utf-8"))
    return ET.fromstring(f"<root>{raw}</root>")


def parse_rule_file(path: Path, variables: dict[str, str] | None = None) -> list[Rule]:
    root = read_wazuh_xml(path)
    variables = dict(variables or {})
    for var in root.findall("var"):
        variables[var.get("name")] = (var.text or "").strip()

    rules: list[Rule] = []
    for group in root.iter("group"):
        # Sadece en dıştaki <group name="..."> blokları; kural içindeki
        # <group>metin</group> etiketlerinin "name" özelliği yoktur.
        if group.get("name") is None:
            continue
        group_names = _split_csv(group.get("name"))
        for rule_elem in group.findall("rule"):
            rules.append(_parse_rule(rule_elem, group_names, path.name, variables))
    return rules


def load_rules(directory: Path) -> dict[int, Rule]:
    """Bir klasördeki tüm .xml kural dosyalarını yükleme sırasıyla okur."""
    rules: dict[int, Rule] = {}
    for path in sorted(directory.glob("*.xml")):
        for rule in parse_rule_file(path):
            rules[rule.id] = rule
    return rules


def children_of(rules: dict[int, Rule]) -> dict[int, list[int]]:
    """Her kural için onu ebeveyn olarak gösteren (alt) kuralların listesi."""
    tree: dict[int, list[int]] = {rid: [] for rid in rules}
    for rule in rules.values():
        for parent in rule.parents:
            tree.setdefault(parent, []).append(rule.id)
    return tree


def summarize(rules: dict[int, Rule]) -> str:
    levels = Counter(r.level for r in rules.values())
    files = Counter(r.source_file for r in rules.values())
    unsupported = Counter(t for r in rules.values() for t in r.unsupported)
    lines = [
        f"Toplam kural: {len(rules)}",
        f"Korelasyon (frequency/timeframe) kuralları: "
        f"{sum(r.is_correlation for r in rules.values())}",
        f"MITRE eşlemesi olan kurallar: {sum(bool(r.mitre) for r in rules.values())}",
        f"Desteklenmeyen etiket içeren kurallar: "
        f"{sum(bool(r.unsupported) for r in rules.values())} {dict(unsupported)}",
        "",
        "Dosyalara göre:",
        *(f"  {name}: {count}" for name, count in sorted(files.items())),
        "",
        "Seviyelere göre (0 = sessiz, 15 = en kritik):",
        *(f"  level {lvl:>2}: {'#' * count} {count}" for lvl, count in sorted(levels.items())),
    ]
    return "\n".join(lines)
