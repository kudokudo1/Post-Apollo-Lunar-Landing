#!/usr/bin/env python3

from pathlib import Path
import re
import json

source = (
    Path.home()
    / ".config/quickshell/components/Colors.qml"
)

root = Path(__file__).resolve().parents[1]
target = root / "appearance/palette"

colors = dict(re.findall(
    r'readonly\s+property\s+color\s+(\w+)\s*:\s*"(#[0-9A-Fa-f]{6})"',
    source.read_text()
))

required = set("""
red orange yellow green omnitrix cyan blue
magenta purple white black dark
""".split())

missing = required - colors.keys()

if missing:
    raise SystemExit(f"Missing colors: {sorted(missing)}")

target.mkdir(parents=True, exist_ok=True)

gtk = "/* Generated Post Apollo palette */\n"
gtk += "".join(
    f"@define-color pa_{name} {value};\n"
    for name, value in colors.items()
)

web = "/* Generated Post Apollo palette */\n:root {\n"
web += "".join(
    f"    --pa-{name}: {value};\n"
    for name, value in colors.items()
)
web += "}\n"

(target / "gtk.css").write_text(gtk)
(target / "web.css").write_text(web)
(target / "colors.json").write_text(
    json.dumps(colors, indent=4) + "\n"
)

print(f"Imported {len(colors)} Post Apollo colors.")

for name, value in colors.items():
    print(f"{name:12} {value}")
