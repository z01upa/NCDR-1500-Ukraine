"""Build a read-only desktop demonstrator; never load or generate CID firmware."""
import argparse
import csv
from hashlib import sha256
import json
from pathlib import Path
import unicodedata

HERE=Path(__file__).resolve().parent
ALPHABET='АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ'
CATEGORIES={'CID','CC','NCDR','VOICE'}
STATES={'draft','ui_label_reported','script_only'}

def glyphs(raw):
    out={}
    for line in raw.splitlines():
        if not line or line.startswith('#'):
            continue
        key,*chars=line.split()
        if len(key)!=1 or key in out or len(chars)!=9:
            raise ValueError('glyph identity or height')
        rows=[int(x,16) for x in chars]
        if not any(rows) or any(not 0<=x<32 for x in rows):
            raise ValueError('glyph bitmap outside 5×9')
        out[key]=rows
    if not set(ALPHABET+ALPHABET.lower())<=set(out):
        raise ValueError('incomplete Ukrainian alphabet')
    for x,y in (('І','Ї'),('і','ї'),('Г','Ґ'),('г','ґ'),('Е','Є'),('е','є')):
        if out[x]==out[y]:
            raise ValueError('loss of a Ukrainian distinction')
    return {'schema':'omega-cid-1bit-v1','width':5,'height':9,'glyphs':out}

def lexicon(raw):
    rows=list(csv.DictReader(raw.splitlines(),delimiter='\t'))
    labels=set()
    for r in rows:
        if (set(r)!={'key','area','en','uk','status'} or r['key'] in labels
                or r['area'] not in CATEGORIES or r['status'] not in STATES
                or any(not v or unicodedata.normalize('NFC',v)!=v for v in r.values())
                or (r['area']=='VOICE')!=(r['status']=='script_only')):
            raise ValueError('invalid label, category, or provenance state')
        labels.add(r['key'])
    return rows

def build():
    f=glyphs((HERE/'glyph_rows.txt').read_text(encoding='utf8'))
    labels=lexicon((HERE/'lexicon.tsv').read_text(encoding='utf8'))
    payload=json.dumps({'font':f,'terms':labels},ensure_ascii=False,separators=(',',':')).replace('<','\\u003c')
    template=(HERE/'demo.template.html').read_text(encoding='utf8')
    if template.count('<!--OMEGA_CID_DATA-->')!=1:
        raise ValueError('wrong standalone template')
    return template.replace('<!--OMEGA_CID_DATA-->',payload).encode(),f,labels

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('html',type=Path)
    ap.add_argument('--json-font',type=Path)
    a=ap.parse_args()
    html,font,rows=build()
    if a.html.suffix.lower()!='.html' or a.json_font and a.json_font.suffix.lower()!='.json':
        ap.error('only browser demo and JSON glyph exports are supported')
    if a.html.exists() or a.json_font and a.json_font.exists():
        ap.error('choose new output paths')
    with a.html.open('xb') as f:
        f.write(html)
    if a.json_font:
        with a.json_font.open('x',encoding='utf8') as f:
            json.dump(font,f,ensure_ascii=False,sort_keys=True,indent=2)
            f.write('\n')
    print(json.dumps(dict(sha256=sha256(html).hexdigest(),glyphs=len(font['glyphs']),
                         alphabet=66,terms=len(rows),native_font_verified=False,installable=False),sort_keys=True))
