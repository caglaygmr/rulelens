"""Veri okuma yardımcıları."""

from __future__ import annotations

import gzip
import json
from collections.abc import Iterator
from pathlib import Path


def resolve(path: Path) -> Path:
    """'x.log' istenirse ve sadece 'x.log.gz' varsa onu döndürür."""
    path = Path(path)
    if path.exists():
        return path
    gz = path.with_name(path.name + ".gz")
    if gz.exists():
        return gz
    raise FileNotFoundError(path)


def open_text(path: Path):
    """Dosyayı metin olarak açar; .gz ise okurken açar (diske açılmış hali yazılmaz)."""
    path = resolve(path)
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def iter_lines(path: Path) -> Iterator[str]:
    with open_text(path) as f:
        for line in f:
            yield line.rstrip("\n")


def load_ait_labels(path: Path) -> dict[int, list[str]]:
    """AIT etiket dosyası → {satır numarası (1'den başlar): [etiketler]}."""
    labels: dict[int, list[str]] = {}
    for line in iter_lines(path):
        if line.strip():
            item = json.loads(line)
            labels[item["line"]] = item["labels"]
    return labels
