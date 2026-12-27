#!/usr/bin/env python3
"""Compile trusted repository CSS/SVG paint slots into native, data-only templates.
Never change input assets. Unknown CSS constructs and encoded URLs stay literal.
"""
import hashlib
import json
import re
import sys
from pathlib import Path
from xml.parsers import expat

NAMES = ('red','orange','yellow','green','omnitrix','cyan','blue','magenta','purple','white','black','dark')
HEX = re.compile(r'#[0-9a-fA-F]{6}\Z')
OPAQUE = re.compile(r'/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\burl\(\s*(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|(?:\\.|[^)])*)\s*\)', re.S|re.I)
DIRECT = {'color','background-color','border-color','border-top-color','border-bottom-color','border-left-color','border-right-color','outline-color','caret-color','fill','stroke','stop-color','flood-color','text-decoration-color','accent-color','column-rule-color'}
SVG_PAINT = {'fill','stroke','stop-color','flood-color','lighting-color','color'}
ATTR = re.compile(r'\s+([A-Za-z_:][\w:.-]*)\s*=\s*(["\'])(.*?)\2',re.S)
TAG = re.compile(r'''<[A-Za-z_:][\w:.-]*(?:[^<>"']|"[^"]*"|'[^']*')*>''',re.S)

def css_slots(text, values):
    masked=OPAQUE.sub(lambda m:' '*len(m.group()),text)
    # Only flat declaration blocks, including those inside @media. Skip unknown
    # functions, comments, selectors, URL payloads and noncanonical shades.
    edits=[]
    for body in re.finditer(r'\{([^{}]*)\}',masked,re.S):
        for d in re.finditer(r'(?:^|;)\s*([\w-]+)\s*:\s*(#[0-9a-fA-F]{6})(?:\s*!important)?\s*(?=;|$)',body[1],re.S|re.I):
            if d[1].lower() not in DIRECT: continue
            a=body.start(1)+d.start(2); b=body.start(1)+d.end(2)
            if text[a:b].upper() in values: edits.append((a,b,values[text[a:b].upper()]))
    return edits

def svg_slots(text, values):
    # Expat validates the document, and provides byte offsets of actual start tags.
    # No DTD, external entity or script execution; only paint attributes are selected.
    data=text.encode('utf-8'); parser=expat.ParserCreate(); edits=[]
    def forbid(*args): raise ValueError('SVG DTD/entity forbidden')
    parser.StartDoctypeDeclHandler=forbid; parser.EntityDeclHandler=forbid
    parser.ExternalEntityRefHandler=forbid
    def start(name, attrs):
        offset=parser.CurrentByteIndex
        left=len(data[:offset].decode('utf-8'))
        tag=TAG.match(text,left)
        if tag is None: raise ValueError('Unrecognized SVG tag')
        for a in ATTR.finditer(tag.group()):
            if a[1] not in SVG_PAINT or not HEX.fullmatch(a[3]): continue
            if a[3].upper() in values:
                edits.append((left+a.start(3),left+a.end(3),values[a[3].upper()]))
    parser.StartElementHandler=start
    parser.Parse(data,True)
    return edits

def render(text, edits, colors, original):
    out=[]; pos=0
    for a,b,i in edits:
        assert pos<=a<b and text[a:b].upper()==original[i]
        out.extend((text[pos:a],text[a:b] if colors[i]==original[i] else colors[i])); pos=b
    out.append(text[pos:]); return ''.join(out)

def cstr(text):
    # Fixed-width octal escapes for non-ASCII/control bytes; no escape ambiguity.
    data=text.encode('utf-8'); lines=[]
    for start in range(0,len(data),80):
        s=''
        for b in data[start:start+80]:
            s+=chr(b) if 32<=b<=126 and b not in (34,92,63) else '\\%03o'%b
        lines.append('"'+s+'"')
    return '\n'.join(lines) or '""'

def self_test():
    v={'#55CFCA':0,'#D16041':1}; orig=['#55CFCA','#D16041']; alt=['#010203','#040506']
    s='/* color: #55CFCA */\n#55CFCA {color: #55cfca !important; background: url("#55CFCA"); border: 1px solid #D16041;} @media (x) { p {stroke: #D16041; color: #55CFCA99;} }'
    e=css_slots(s,v); assert len(e)==2; assert render(s,e,orig,orig)==s
    r=render(s,e,alt,orig); assert 'color: #010203 !important' in r and 'stroke: #040506;' in r and 'url("#55CFCA")' in r
    s='<svg xmlns="http://www.w3.org/2000/svg"><!-- <path fill="#55CFCA"/> --><path id="#55CFCA" fill="#55cfca" stroke="#D16041" d="M0 0"/><text>星 #55CFCA</text></svg>'
    e=svg_slots(s,v); assert len(e)==2; assert render(s,e,orig,orig)==s; assert 'fill="#010203" stroke="#040506"' in render(s,e,alt,orig)
    try: svg_slots('<!DOCTYPE svg [<!ENTITY x "#55CFCA">]><svg fill="&x;"/>',v)
    except ValueError: pass
    else: raise AssertionError('DTD accepted')
    assert cstr('a\n"\\星')=='"a\\012\\042\\134\\346\\230\\237"'

def build(root, out):
    self_test()
    p=json.loads((root/'appearance/themes/original-post-apollo.json').read_text())['palette']
    if set(p)!=set(NAMES) or any(not HEX.fullmatch(p[n]) for n in NAMES): raise ValueError('Invalid seed')
    orig=[p[n].upper() for n in NAMES]; values={v:i for i,v in enumerate(orig)}
    if len(values)!=12: raise ValueError('Ambiguous original palette')
    alt=[f'#{i+1:02X}0203' for i in range(12)]
    assert not set(alt)&set(orig)
    paths=[root/'src/resources/about.css',root/'appearance/web/user-stylesheet.css']
    icons=root/'appearance/assets/icons'
    if not icons.is_dir(): raise ValueError('Missing imported SVG assets')
    paths+=sorted(icons.glob('*.svg'))
    if len(paths)<3: raise ValueError('No imported SVG assets')
    out.mkdir(parents=True,exist_ok=True); (out/'expected').mkdir(exist_ok=True)
    header=['/* Generated by generate-asset-templates.py; do not hand edit. */']
    records=[]; report=['# B5b.3 — Theme asset paint slots','', 'Exact direct CSS colors and SVG paint attributes only. Original files are unchanged.', '', '| Asset | Slots | SHA256 |','|---|---:|---|']
    for idx,path in enumerate(paths):
        if not path.is_file() or path.is_symlink(): raise ValueError(f'Unexpected asset {path}')
        raw=path.read_bytes(); text=raw.decode('utf-8'); name=path.relative_to(root).as_posix()
        if len(raw)>256*1024 or '\0' in text: raise ValueError(f'Unsupported asset {name}')
        edits=svg_slots(text,values) if path.suffix=='.svg' else css_slots(text,values)
        edits=sorted(edits); assert render(text,edits,orig,orig).encode()==raw
        (out/'expected'/str(idx)).write_bytes(render(text,edits,alt,orig).encode())
        header.append(f'static const AssetPart asset_{idx}[] = {{'); pos=0
        for a,b,i in edits:
            header.append('{ '+cstr(text[pos:a])+f', {i}, '+cstr(text[a:b])+' },'); pos=b
        header.append('{ '+cstr(text[pos:])+', -1, NULL },\n};')
        records.append((idx,name)); report.append(f'| `{name}` | {len(edits)} | `{hashlib.sha256(raw).hexdigest()}` |')
    header.append('static const AssetTemplate assets[] = {')
    for idx,name in records: header.append('{ '+cstr(name)+f', asset_{idx}, G_N_ELEMENTS (asset_{idx}) }},')
    header.append('};\nstatic const gchar * const original_colors[] = { '+', '.join(cstr(c) for c in orig)+' };')
    (out/'pa-theme-asset-data.h').write_text('\n'.join(header)+'\n')
    (out/'asset-coverage.md').write_text('\n'.join(report)+'\n\nExcluded: encoded data URLs, inline SVG CSS, gradients/functions, shorthand colors, noncanonical shades and other declarations. Native GTK and WebKit application remain separate integration work.\n')
    print(f'PASS: {len(paths)} actual assets compiled into paint templates; originals reconstruct byte for byte.')

if __name__=='__main__':
    if sys.argv[1:]==['--self-test']: self_test(); print('PASS: generator fixtures')
    else: build(Path(sys.argv[1]).resolve(),Path(sys.argv[2]))
