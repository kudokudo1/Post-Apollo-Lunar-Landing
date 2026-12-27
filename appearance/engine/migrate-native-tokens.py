"""Conservative migration of native component colors and explicit shadow colors."""
import json
import re
import sys
from pathlib import Path

# Mask strings, comments and url() before scanning CSS structure. Preserve offsets.
OPAQUE = re.compile(r'/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\burl\(\s*(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|(?:\\.|[^)])*)\s*\)', re.S | re.I)
FAMILIES = {
    'buttons': r'(?<![\w-])(?:button|togglebutton|menubutton)(?![\w-])',
    'navigation': r'(?<![\w-])(?:headerbar|toolbarview|tabbar|tabbox|tab|entry|location-entry)(?![\w-])|bookmark-bar|pa-url|pa-site-menu|pa-current-bookmark',
    'menus': r'(?<![\w-])(?:popover|modelbutton|tooltip|menu)(?![\w-])',
    'preferences': r'preferences|pa-pref|pa-nav-|pa-pencil',
    'scrollbars': r'(?<![\w-])scrollbar(?![\w-])|pa-neon',
}
FAMILIES = {k:re.compile(v) for k,v in FAMILIES.items()}
def eligible(selector):
    return all(any(p.search(x) for p in FAMILIES.values()) for x in selector.split(','))
SHADOWS = {'box-shadow', 'text-shadow', '-gtk-icon-shadow'}
HEX_TOKEN = re.compile(r'(?<![\w#-])#[0-9a-fA-F]{6}(?![\w-])')
SAFE_FUNCTIONS = {'alpha', 'shade', 'mix', 'rgb', 'rgba'}
DIRECT = {'color', 'background-color', 'border-color', 'border-top-color',
          'border-right-color', 'border-bottom-color', 'border-left-color',
          'outline-color', 'caret-color', '-gtk-secondary-caret-color'}
BORDERS = {'border', 'border-top', 'border-right', 'border-bottom', 'border-left', 'outline'}
HEX = r'#[0-9a-fA-F]{6}'

def mask(s):
    return OPAQUE.sub(lambda m: ''.join('\n' if c == '\n' else ' ' for c in m.group()), s)

def migrate(s, colors):
    by_value = {v.upper(): '@pa_'+k for k,v in colors.items()}
    if len(by_value) != len(colors): raise ValueError('Ambiguous original palette values')
    masked = mask(s)
    edits = []
    depth = parens = brackets = 0
    start = body = 0
    selector = ''
    for i,c in enumerate(masked):
        if c == '(': parens += 1
        elif c == ')': parens -= 1
        elif c == '[': brackets += 1
        elif c == ']': brackets -= 1
        if min(parens,brackets) < 0: raise ValueError('Unbalanced CSS')
        if parens or brackets: continue
        if c == '{':
            if depth == 0:
                selector = masked[start:i].strip()
                body = i+1
            depth += 1
        elif c == '}':
            depth -= 1
            if depth < 0: raise ValueError('Unbalanced CSS')
            if depth: continue
            # Do not touch at-rules, mixed out-of-scope selector lists, or nested rules.
            if (selector and not selector.startswith('@') and
                eligible(selector) and
                '{' not in masked[body:i]):
                for d in re.finditer(r'(?:^|;)\s*([\w-]+)\s*:\s*([^;]*?)(?=;|$)', masked[body:i], re.S):
                    prop = d.group(1).lower()
                    value = d.group(2)
                    if prop in DIRECT:
                        m = re.fullmatch(r'\s*('+HEX+r')\s*', value)
                        candidates = [(m.start(1),m.end(1))] if m else []
                    elif prop in BORDERS:
                        m = re.fullmatch(r'\s*(?:\d+(?:\.\d+)?px\s+)?(?:solid|dashed|dotted|double)\s+('+HEX+r')\s*', value)
                        candidates = [(m.start(1),m.end(1))] if m else []
                    elif prop in SHADOWS:
                        # GTK's explicit shadow colors, including known color functions.
                        # Never alter unknown functions, strings, URLs or noncanonical shades.
                        original_value = s[body+d.start(2):body+d.end(2)]
                        if original_value != value: continue
                        functions = set(re.findall(r'([\w-]+)\s*\(', value))
                        if not functions <= SAFE_FUNCTIONS: continue
                        candidates = [(m.start(),m.end()) for m in HEX_TOKEN.finditer(value)]
                    else: continue
                    for left,right in candidates:
                        a = body+d.start(2)+left
                        b = body+d.start(2)+right
                        old = s[a:b]
                        if old.upper() not in by_value: continue
                        edits.append((a,b,old,by_value[old.upper()],prop,' '.join(selector.split())))
            start = i+1
        elif c == ';' and depth == 0:
            start = i+1
    if depth or parens or brackets: raise ValueError('Unbalanced CSS')
    out=s
    for a,b,old,new,_,_ in reversed(edits): out=out[:a]+new+out[b:]
    # Reverse edits at their shifted locations, proving everything else is identical.
    restored=out; shift=0; positions=[]
    for a,b,old,new,_,_ in edits:
        positions.append((a+shift,old,new)); shift+=len(new)-(b-a)
    for a,old,new in reversed(positions):
        assert restored[a:a+len(new)]==new
        restored=restored[:a]+old+restored[a+len(new):]
    assert restored==s
    return out,edits

def self_test():
    c={'cyan':'#55CFCA','red':'#D16041'}
    s=("/* #55CFCA */\n@define-color x #55CFCA;\n"
       "button.a, button.b {color: #55cfca; border: 1px solid #D16041; box-shadow: 0 0 2px #55CFCA, inset 0 0 3px alpha(#D16041, .5); background-image: url(\"#55CFCA\");}\n"
       "label, button {color: #55CFCA;}\n"
       "button {color: #55CFCAaa; background-color: shade(#55CFCA, .5); text-shadow: 0 0 2px unknown(#55CFCA); }\n"
       "popover, headerbar {color: #D16041;}\n"
       "scrollbar slider {box-shadow: 0 0 2px mix(#55CFCA, #D16041, .5); }\n"
       "@keyframes example { from {color: #55CFCA;} }\n")
    out, edits=migrate(s,c)
    assert len(edits)==7, edits
    assert 'color: @pa_cyan;' in out and 'solid @pa_red;' in out
    assert 'alpha(@pa_red, .5)' in out and 'mix(@pa_cyan, @pa_red, .5)' in out
    assert 'label, button {color: #55CFCA;}' in out and 'shade(#55CFCA' in out
    assert 'unknown(#55CFCA)' in out and 'url("#55CFCA")' in out
    assert 'from {color: #55CFCA;}' in out
    assert migrate(out,c)[0]==out

if __name__=='__main__':
    self_test()
    src,seed,dest,report=map(Path,sys.argv[1:5])
    s=src.read_bytes().decode('utf-8')
    out,edits=migrate(s,json.loads(seed.read_text())['palette'])
    dest.write_bytes(out.encode('utf-8'))
    rows=['# B5b.2 — Native component and shadow color migration','',f'Changed color tokens: {len(edits)}','', 'Exact canonical RGB values only. Direct colors and explicit GTK shadow color arguments. No selector or rule order changes.','']
    for a,b,old,new,prop,selector in edits:
        rows.append(f'- Line {s.count(chr(10),0,a)+1}: `{prop}: {old}` → `{new}` — `{selector}`')
    report.write_text('\n'.join(rows)+'\n')
    print(f'PASS: Lexer fixtures and byte-for-byte reverse migration; {len(edits)} color tokens selected.')
