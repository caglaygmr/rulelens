"""Wazuh desen dillerinin Python karşılıkları.

Wazuh'ta üç desen türü var:

* **OS_Match (sregex / osmatch):** düz metin arama. Sadece ``^`` (başta),
  ``$`` (sonda), ``|`` (veya) ve ``!`` (değil) özel.
* **OS_Regex (regex / osregex):** küçük bir regex dili. ``\\w \\d \\s \\p \\.``
  gibi sınıflar ve ``+ *`` niceleyicileri var. İki önemli fark:
    - ``.`` gerçek bir nokta, ``\\.`` ise "herhangi bir karakter".
    - Niceleyiciler geri dönmez (backtracking yok) ve bir sonraki desen
      parçası eşleştiği anda dururlar. ``\\.*[`` ilk ``[`` görülünce durur.
* **PCRE2:** standart regex (Python ``re`` ile büyük ölçüde uyumlu).

OS_Match ve OS_Regex büyük/küçük harfe duyarsız, PCRE2 duyarlıdır.
Kaynak: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/regex.html
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

# OS_Regex karakter sınıfları → Python regex
_CLASSES = {
    "w": r"[A-Za-z0-9\-@_]",
    "W": r"[^A-Za-z0-9\-@_]",
    "d": r"[0-9]",
    "D": r"[^0-9]",
    "s": r" ",
    "S": r"[^ ]",
    "t": r"\t",
    "p": r"[()*+,\-.:;<=>?\[\]!\"'#$%&|{}]",
    ".": r"[\s\S]",
}


@dataclass(frozen=True)
class Match:
    """Eşleşme sonucu: yakalanan gruplar ve eşleşmenin bittiği konum."""

    groups: tuple[str, ...]
    end: int


def _split_alternatives(pattern: str) -> list[str]:
    """Kaçışsız '|' karakterlerinden böler ('\\|' gerçek bir boru karakteridir)."""
    parts, buf, i = [], [], 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            buf.append(pattern[i : i + 2])
            i += 2
            continue
        if c == "|":
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(c)
        i += 1
    parts.append("".join(buf))
    return parts


def _tokenize(alt: str) -> list[tuple]:
    """Bir alternatifi parçalara ayırır: (tür, python_regex, niceleyici)."""
    tokens: list[tuple] = []
    i, n = 0, len(alt)
    while i < n:
        c = alt[i]
        if c == "\\" and i + 1 < n:
            nxt = alt[i + 1]
            i += 2
            if nxt in _CLASSES:
                quant = ""
                if i < n and alt[i] in "+*":
                    quant = alt[i]
                    i += 1
                tokens.append(("cls", _CLASSES[nxt], quant))
            else:  # \$ \( \) \\ \| \< ve tanınmayanlar: gerçek karakter
                tokens.append(("lit", re.escape(nxt), ""))
            continue
        if c == "(":
            tokens.append(("open", "(", ""))
        elif c == ")":
            tokens.append(("close", ")", ""))
        elif c == "^" and i == 0:
            tokens.append(("bol", "^", ""))
        elif c == "$" and i == n - 1:
            tokens.append(("eol", "$", ""))
        else:
            tokens.append(("lit", re.escape(c), ""))
        i += 1
    return tokens


def _next_atom(tokens: list[tuple], k: int) -> str | None:
    """k'dan sonraki ilk karakter tüketen parça (grup parantezleri atlanır)."""
    for kind, rx, _ in tokens[k + 1 :]:
        if kind in ("lit", "cls"):
            return rx
        if kind == "eol":
            return None
    return None


def _translate(alt: str) -> str:
    tokens = _tokenize(alt)
    out = []
    for k, (kind, rx, quant) in enumerate(tokens):
        if kind == "cls" and quant:
            nxt = _next_atom(tokens, k)
            # Sonraki parça eşleşince dur; tükettiğini geri verme (possessive)
            step = rx if nxt is None else f"(?:(?!{nxt}){rx})"
            out.append(f"{rx}{step}*+" if quant == "+" else f"{step}*+")
        else:
            out.append(rx)
    return "".join(out)


class OSRegex:
    """OS_Regex deseni. ``search`` ilk eşleşen alternatifi döndürür."""

    def __init__(self, pattern: str):
        self.pattern = pattern
        self._alts = [re.compile(_translate(a), re.IGNORECASE) for a in _split_alternatives(pattern)]

    def search(self, text: str) -> Match | None:
        for rx in self._alts:
            m = rx.search(text)
            if m:
                return Match(tuple(g or "" for g in m.groups()), m.end())
        return None


class OSMatch:
    """OS_Match deseni: düz metin, harfe duyarsız."""

    def __init__(self, pattern: str):
        self.pattern = pattern
        self.negated = pattern.startswith("!")
        body = pattern[1:] if self.negated else pattern
        self._alts = []
        for alt in body.split("|"):
            start, end = alt.startswith("^"), alt.endswith("$") and len(alt) > 1
            text = alt[1 if start else 0 : -1 if end else None].lower()
            self._alts.append((start, end, text))

    def _hit(self, text: str) -> bool:
        low = text.lower()
        for start, end, needle in self._alts:
            if start and end:
                if low == needle:
                    return True
            elif start:
                if low.startswith(needle):
                    return True
            elif end:
                if low.endswith(needle):
                    return True
            elif needle in low:
                return True
        return False

    def search(self, text: str) -> Match | None:
        return Match((), 0) if self._hit(text) != self.negated else None


class PCRE2:
    def __init__(self, pattern: str):
        self.pattern = pattern
        self._rx = re.compile(pattern)

    def search(self, text: str) -> Match | None:
        m = self._rx.search(text)
        return Match(tuple(g or "" for g in m.groups()), m.end()) if m else None


Pattern = OSRegex | OSMatch | PCRE2

_TYPES = {"osregex": OSRegex, "osmatch": OSMatch, "pcre2": PCRE2}


@lru_cache(maxsize=None)
def compile_pattern(pattern: str, kind: str) -> Pattern:
    """kind: 'osregex', 'osmatch' veya 'pcre2'."""
    return _TYPES[kind](pattern)
