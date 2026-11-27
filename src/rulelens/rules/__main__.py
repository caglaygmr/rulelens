"""Kural setinin özetini yazdırır: uv run python -m rulelens.rules [klasör]"""

import sys
from pathlib import Path

from rulelens.rules.parser import load_rules, summarize

target = Path(sys.argv[1] if len(sys.argv) > 1 else "data/raw/rules")
print(summarize(load_rules(target)))
