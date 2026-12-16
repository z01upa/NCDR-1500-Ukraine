"""Dictionary-free one-city lab build. Reuses odyssey's independent readback and release locks."""
import argparse, hashlib, json, re, subprocess, sys, tempfile, unicodedata
from pathlib import Path
from xml.etree import ElementTree as ET

UK=dict(zip("АБВГҐДЕЖЗИІКЛМНОПРСТУФХЦЧШЩ","A B V H G D E ZH Z Y I K L M N O P R S T U F KH TS CH SH SHCH".split(),strict=True))
IOT={'Є':('YE','IE'),'Ї':('YI','I'),'Й':('Y','I'),'Ю':('YU','IU'),'Я':('YA','IA')}

def label(name,profile='uk',road=True):
    text=' '.join(unicodedata.normalize('NFC',name).split())
    # Spell out the numero sign only as a separate Ukrainian road-name
    # token before an ASCII number. Preserve digits and the original OSM
    # string; collision checks still reject equal output keys.
    if profile=='uk' and road:
        text=re.sub(r'(?<!\S)№\s*(?=[0-9]+(?:\s|$))','NO ',text)
    if any(not c.isascii() and (profile!='uk' or c not in '’ʼ' and c.upper() not in UK and c.upper() not in IOT and c.upper()!='Ь') for c in text):
        raise ValueError('unsupported alphabet: '+name)
    text=text.upper()
    if profile=='uk' and road:
        text=text.removeprefix('ВУЛИЦЯ ').removesuffix(' ВУЛИЦЯ')
    result=''
    start=True
    for i,c in enumerate(text):
        if c in "’ʼ'Ь" and profile=='uk':
            continue
        if c in ' -':
            result+=' '
            start=True
            continue
        if c in IOT:
            result+=IOT[c][not start]
        elif c=='Г' and i and text[i-1]=='З':
            result+='GH'
        elif c in UK:
            result+=UK[c]
        elif c.isascii() and c.isalnum():
            result+=c
        else:
            raise ValueError('unsupported character: '+name)
        start=False
    return validate(' '.join(result.split()))

def validate(value):
    if len(value)>35 or not re.fullmatch('[A-Z0-9]+(?: [A-Z0-9]+)*',value):
        raise ValueError('invalid or long label: '+value)
    return value

def run():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('root',type=Path)
    p.add_argument('action',choices=['build','verify'])
    p.add_argument('out',type=Path)
    p.add_argument('--source',type=Path,required=True)
    p.add_argument('--source-sha256',required=True)
    p.add_argument('--city',required=True)
    p.add_argument('--profile',choices=['uk','ascii'],required=True)
    p.add_argument('--overrides',type=Path)
    p.add_argument('--bbox',nargs=4,required=True)
    p.add_argument('--budget',type=int,default=2500)
    a=p.parse_args()
    data=a.source.read_bytes()
    if hashlib.sha256(data).hexdigest()!=a.source_sha256:
        raise ValueError('source revision mismatch')
    if b'<!DOCTYPE' in data.upper():raise ValueError('DTD not supported')
    names={t.attrib['v'] for t in ET.fromstring(data).findall("way/tag[@k='name']")}
    mapping=json.loads(a.overrides.read_text('utf8')) if a.overrides else {}
    if not isinstance(mapping,dict) or set(mapping)-names:raise ValueError('unknown override')
    for v in mapping.values():validate(v)
    for k in sorted(names-set(mapping)):
        try:mapping[k]=label(k,a.profile)
        except ValueError:pass # irrelevant names may be outside bbox. region.py requires every retained name via labels[name].
    with tempfile.TemporaryDirectory(dir=a.out.absolute().parent) as tmp:
        path=Path(tmp)/'auto.json'
        path.write_text(json.dumps(mapping,ensure_ascii=False,sort_keys=True),'utf8')
        subprocess.run([sys.executable,'-B',str(a.root/'evidence/omega-odyssey/factory/region.py'),str(a.root),
             a.action,str(a.out),'--source',str(a.source),'--source-sha256',a.source_sha256,
             '--city',label(a.city,a.profile,False),'--labels',str(path),'--bbox',*a.bbox,'--budget',str(a.budget)],check=True)

if __name__=='__main__':run()
