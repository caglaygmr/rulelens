"""Wazuh kural motorunun Python simülasyonu.

Bir log satırı için Wazuh'un hangi kuralı tetikleyeceğini bulur:

1. Satır decoder'lardan geçer (bkz. decoders.py).
2. Kök kurallar (ebeveyni olmayanlar) sırayla denenir; ilk eşleşen seçilir.
3. Seçilen kuralın çocukları denenir; eşleşen çocuk varsa ona inilir.
   En derindeki eşleşen kural sonuçtur.
4. Korelasyon kuralları (frequency/timeframe) geçmiş olayları sayar.

Satırlar zaman sırasıyla verilmelidir; korelasyon için motor durum tutar.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from rulelens.engine.decoders import DecoderSet, Event
from rulelens.engine.osregex import Pattern, compile_pattern
from rulelens.rules.parser import Rule, load_rules

# Koşul etiketi → (olaydaki alan(lar), varsayılan desen türü)
_FIELD_CONDITIONS = {
    "program_name": (("program_name",), "osmatch"),
    "hostname": (("hostname",), "osmatch"),
    "user": (("srcuser", "dstuser"), "osmatch"),
    "url": (("url",), "osmatch"),
    "id": (("id",), "osmatch"),
    "status": (("status",), "osmatch"),
    "action": (("action",), "osmatch"),
    "protocol": (("protocol",), "osmatch"),
    "extra_data": (("extra_data",), "osmatch"),
    "data": (("data",), "osmatch"),
    "system_name": (("system_name",), "osmatch"),
    "srcport": (("srcport",), "osmatch"),
    "dstport": (("dstport",), "osmatch"),
}

# same_* bayrağı → karşılaştırılacak alan
_SAME_FLAGS = {
    "same_source_ip": "srcip", "same_srcip": "srcip", "same_dstip": "dstip",
    "same_user": "dstuser", "same_srcuser": "srcuser", "same_dstuser": "dstuser",
    "same_id": "id", "same_url": "url", "same_srcport": "srcport",
    "same_dstport": "dstport", "same_protocol": "protocol", "same_action": "action",
}


def _is_simple_http_request(ev: Event) -> bool:
    # Wazuh: sorgu parametresi olmayan basit bir GET isteği mi?
    url = ev.fields.get("url") or ""
    return (ev.fields.get("protocol") or "").upper() == "GET" and "?" not in url


# Wazuh'un C koduna gömülü kontrollerden desteklediklerimiz
_COMPILED_RULES = {"is_simple_http_request": _is_simple_http_request}


# different_* bayrağı → sayılan geçmiş olayda bu alan mevcut olaydakinden FARKLI olmalı
_DIFFERENT_FLAGS = {"different_url": "url", "different_srcip": "srcip"}


@dataclass
class Result:
    rule_id: int | None
    level: int
    event: Event
    # Kökten sonuca kadar eşleşen kurallar (trace=True ise)
    path: list[int] = field(default_factory=list)
    # (gölgelenen kural, onu gölgeleyen kardeş): koşulları uyduğu halde,
    # aynı ebeveyn altında önce denenen bir kardeş kazandığı için seçilmeyenler
    shadowed: list[tuple[int, int]] = field(default_factory=list)

    @property
    def alerted(self) -> bool:
        """Wazuh'un varsayılan ayarıyla (log_alert_level=3) alert yazılır mı?"""
        return self.rule_id is not None and self.level >= 3


class _CompiledRule:
    def __init__(self, rule: Rule):
        self.rule = rule
        self.checks: list[tuple[str, tuple[str, ...] | str, Pattern, bool]] = []
        for cond in rule.conditions:
            if cond.tag in ("match", "regex"):
                kind = cond.attrs.get("type", "osmatch" if cond.tag == "match" else "osregex")
                self.checks.append(("log", "log", compile_pattern(cond.value, kind), cond.negate))
            elif cond.tag in ("srcip", "dstip"):
                self.checks.append(("ip", cond.tag, _IPMatcher(cond.value), cond.negate))
            elif cond.tag == "field":
                kind = cond.attrs.get("type", "osregex")
                self.checks.append(("fields", (cond.attrs["name"],),
                                    compile_pattern(cond.value, kind), cond.negate))
            elif cond.tag in _FIELD_CONDITIONS:
                names, default = _FIELD_CONDITIONS[cond.tag]
                kind = cond.attrs.get("type", default)
                self.checks.append(("fields", names, compile_pattern(cond.value, kind), cond.negate))
            else:  # location vb.
                self.checks.append(("never", cond.tag, None, False))

    def matches(self, ev: Event) -> bool:
        r = self.rule
        if r.decoded_as is not None and r.decoded_as != ev.decoder:
            return False
        if r.maxsize is not None and len(ev.full_log) <= r.maxsize:
            return False
        if r.compiled_rule is not None:
            check = _COMPILED_RULES.get(r.compiled_rule)
            if check is None or not check(ev):
                return False
        for kind, target, pattern, negate in self.checks:
            if kind == "never":
                return False
            if kind == "log":
                hit = pattern.search(ev.log) is not None
            elif kind == "ip":
                hit = pattern.match(ev.fields.get(target))
            else:
                values = [_value(ev, name) for name in target]
                values = [v for v in values if v is not None]
                hit = any(pattern.search(v) is not None for v in values) if values else False
                if not values and not negate:
                    return False
            if hit == negate:
                return False
        return True


class _IPMatcher:
    """<srcip>192.168.0.0/16,!10.0.0.1</srcip> gibi IP/CIDR listeleri."""

    def __init__(self, text: str):
        self.negated = text.startswith("!")
        self.nets = []
        for part in text.lstrip("!").replace(" ", "").split(","):
            try:
                self.nets.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                pass

    def match(self, value: str | None) -> bool:
        if not value:
            return False
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return False
        hit = any(ip in net for net in self.nets)
        return hit != self.negated


def _value(ev: Event, name: str) -> str | None:
    if name in ("program_name", "hostname"):
        return getattr(ev, name)
    return ev.fields.get(name)


def _event_time(ev: Event, fallback: float) -> float:
    """Olayın zamanını saniye olarak çıkarır (syslog veya web logu)."""
    ts = ev.timestamp
    try:
        if ts and ts[0].isdigit():
            return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
        if ts:
            return datetime.strptime(f"2000 {ts}", "%Y %b %d %H:%M:%S").timestamp()
        if "[" in ev.full_log and "]" in ev.full_log:  # Apache: [22/Sep/2025:06:27:06 +0000]
            raw = ev.full_log.split("[", 1)[1].split("]", 1)[0]
            return datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        pass
    return fallback


class RuleEngine:
    def __init__(self, rules: dict[int, Rule], decoders: DecoderSet, order: str = "level0_first",
                 fts: bool = False, frequency_offset: int = 2):
        """
        order: kardeş kuralların deneme sırası. Wazuh'un gerçek sırası
            belgelenmemiş; doğrulama verisiyle seçilir: 'load' (dosya sırası),
            'level_desc' (yüksek seviye önce), 'level0_first' (önce level 0,
            sonra yüksekten düşüğe).
        fts: "ilk kez görüldü" (if_fts) kuralları çalışsın mı? Uzun süredir
            çalışan bir Wazuh kullanıcıların çoğunu zaten görmüştür; motor ise
            sıfır hafızayla başlar. Bu yüzden varsayılan olarak kapalı.
        frequency_offset: korelasyon eşiğine eklenecek düzeltme. OSSEC belgesine göre
            kural ``frequency`` değerinden 2 fazla olayda tetiklenir; CAM-LDS
            doğrulaması da +2'yi destekliyor (docs/notlar/04).
        """
        self.rules = rules
        self.decoders = decoders
        self.fts = fts
        self.frequency_offset = frequency_offset
        self.compiled = {rid: _CompiledRule(r) for rid, r in rules.items()}
        load_pos = {rid: i for i, rid in enumerate(rules)}

        def sort(ids: list[int]) -> list[int]:
            key = {
                "load": lambda i: load_pos[i],
                "level_desc": lambda i: (-rules[i].level, load_pos[i]),
                "level0_first": lambda i: (rules[i].level != 0, -rules[i].level, load_pos[i]),
            }[order]
            return sorted(set(ids), key=key)

        children: dict[int, list[int]] = defaultdict(list)
        by_group: dict[str, list[int]] = defaultdict(list)
        for rid, r in rules.items():
            for g in r.groups:
                by_group[g].append(rid)
        for rid, r in rules.items():
            for parent in r.parents:
                children[parent].append(rid)
            for g in r.if_group + r.if_matched_group:
                for parent in by_group[g]:
                    if parent != rid:
                        children[parent].append(rid)
        self.children = {rid: sort(ids) for rid, ids in children.items()}

        # Kök kurallar: ebeveyni yok. Koşulu da çocuğu da olmayan "şablon"
        # kurallar (id 1-7) her şeyle eşleşeceği için hariç.
        roots = [rid for rid, r in rules.items()
                 if not r.parents and not r.if_group and not r.if_matched_group
                 and (r.conditions or r.decoded_as or r.maxsize or self.children.get(rid))]
        self.roots = sort(roots)

        # Korelasyon durumu: kural id → son eşleşen olaylar (zaman, alanlar)
        self._history: dict[int, deque] = defaultdict(lambda: deque(maxlen=10_000))
        self._group_history: dict[str, deque] = defaultdict(lambda: deque(maxlen=10_000))
        self._ignored_until: dict[int, float] = {}
        # Korelasyon kuralı tetiklenince saydığı olaylar "harcanır": sayaç sıfırlanır.
        # (kural id, same_* alan değerleri) → o ana kadarki son olay numarası
        self._consumed: dict[tuple, int] = {}
        self._fts_seen: set = set()
        self._clock = 0.0
        self._seq = 0

    @classmethod
    def from_dirs(cls, rules_dir: Path, decoders_dir: Path, **kw) -> RuleEngine:
        return cls(load_rules(Path(rules_dir)), DecoderSet.load(Path(decoders_dir)), **kw)

    # --- korelasyon -----------------------------------------------------------
    def _correlation_ok(self, rule: Rule, ev: Event, now: float) -> bool:
        if rule.frequency is None:
            return True
        if self._ignored_until.get(rule.id, -1) > now:
            return False
        sources = [self._history[s] for s in rule.if_matched_sid]
        sources += [self._group_history[g] for g in rule.if_matched_group]
        same = [_SAME_FLAGS[f] for f in rule.flags if f in _SAME_FLAGS]
        different = [_DIFFERENT_FLAGS[f] for f in rule.flags if f in _DIFFERENT_FLAGS]
        key = (rule.id, *(ev.fields.get(f) for f in same))
        consumed = self._consumed.get(key, -1)
        window = rule.timeframe or 0
        count = 0
        for hist in sources:
            for seq, t, fields in reversed(hist):
                if now - t > window or seq <= consumed:
                    break
                if all(fields.get(f) is not None and fields.get(f) == ev.fields.get(f) for f in same) \
                        and all(fields.get(f) != ev.fields.get(f) for f in different):
                    count += 1
        if count >= rule.frequency + self.frequency_offset:
            self._consumed[key] = self._seq
            return True
        return False

    def _remember(self, rule: Rule, ev: Event, now: float) -> None:
        snapshot = (self._seq, now, dict(ev.fields))
        self._history[rule.id].append(snapshot)
        for g in rule.groups:
            self._group_history[g].append(snapshot)

    def _check(self, rid: int, ev: Event, now: float) -> bool:
        rule = self.rules[rid]
        if not self.compiled[rid].matches(ev):
            return False
        if "if_fts" in rule.flags:
            if not self.fts:
                return False
            key = (rid, ev.decoder, ev.fields.get("srcuser"), ev.fields.get("dstuser"))
            if key in self._fts_seen:
                return False
            self._fts_seen.add(key)
        return self._correlation_ok(rule, ev, now)

    # --- değerlendirme --------------------------------------------------------
    def _descend(self, rid: int, ev: Event, now: float, path: list[int],
                 shadowed: list[tuple[int, int]] | None = None) -> int:
        path.append(rid)
        kids = self.children.get(rid, ())
        for i, child in enumerate(kids):
            if self._check(child, ev, now):
                if shadowed is not None:
                    self._record_shadowed(kids[i + 1:], child, ev, shadowed)
                return self._descend(child, ev, now, path, shadowed)
        return rid

    def _record_shadowed(self, later: tuple | list, winner: int, ev: Event,
                         shadowed: list[tuple[int, int]]) -> None:
        # Sadece durumsuz koşullara bakılır; korelasyon ve "ilk kez" kuralları
        # geçmişe bağlı olduğu için burada değerlendirilmez.
        for rid in later:
            rule = self.rules[rid]
            if rule.frequency is None and "if_fts" not in rule.flags and self.compiled[rid].matches(ev):
                shadowed.append((rid, winner))

    def evaluate(self, line: str, trace: bool = False) -> Result:
        ev = self.decoders.decode(line)
        self._seq += 1
        now = _event_time(ev, self._clock)
        self._clock = max(self._clock, now)
        for rid in self.roots:
            rule = self.rules[rid]
            if rule.category and rule.category != ev.decoder_type:
                continue
            if not rule.category and ev.decoder_type != "syslog":
                continue
            if not self._check(rid, ev, now):
                continue
            path: list[int] = []
            shadowed: list[tuple[int, int]] | None = [] if trace else None
            final = self._descend(rid, ev, now, path, shadowed)
            for matched in path:  # korelasyon için zincirdeki tüm kuralları kaydet
                self._remember(self.rules[matched], ev, now)
            rule = self.rules[final]
            if rule.ignore:
                self._ignored_until[final] = now + rule.ignore
            return Result(final, 0 if rule.noalert else rule.level, ev,
                          path if trace else [], shadowed or [])
        return Result(None, 0, ev)
