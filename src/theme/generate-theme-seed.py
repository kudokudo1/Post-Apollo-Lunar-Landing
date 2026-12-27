"""Generate a C string from the single portable built-in JSON source."""
import json
import sys
from pathlib import Path
source, target = map(Path, sys.argv[1:])
raw = source.read_text(encoding='utf-8')
# JSON's ASCII string escaping also produces a valid C literal for this ASCII seed.
if not raw.isascii():
    raise SystemExit('Built-in palette must be ASCII')
json.loads(raw)
target.write_text('static const char pa_theme_seed[] = ' + json.dumps(raw) + ';\n')
