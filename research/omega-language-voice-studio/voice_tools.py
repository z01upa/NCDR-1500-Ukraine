"""Versioned Ukrainian scripts and local rendering: custom text, not Siemens commands."""
import base64
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
import unicodedata

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'omega-voice-studio'))
from studio import catalog,make_pack,verify_pack,PROFILE,normalize,ffdecode,wav_header,stock_structure
from cid_assets import read,loads,dumps,digest

SCRIPT='omega-author-navigation-script-1'
def base():
    return dict(schema=SCRIPT,version=1,overrides={})
def validate(s):
    base_dict=catalog()
    if (type(s) is not dict or set(s)!={'schema','version','overrides'} or s['schema']!=SCRIPT or
        type(s['version']) is not int or not 1<=s['version']<=100000 or type(s['overrides']) is not dict
        or not set(s['overrides'])<=set(base_dict)):
        raise ValueError('wrong versioned author voice script')
    for phrase in s['overrides'].values():
        if (type(phrase) is not str or not 1<=len(phrase)<=180 or len(phrase.split())>24
            or not any('а'<=c.lower()<='я' or c.lower() in 'ґєії' for c in phrase)
            or any(unicodedata.category(c)[0]=='C' for c in phrase) or
            unicodedata.normalize('NFC',phrase)!=phrase or phrase!=phrase.strip()):
            raise ValueError('use a short Ukrainian sentence, max 180 characters and 24 words')
    return {**base_dict,**s['overrides']}
def edit(s,key,text):
    validate(s)
    out=dict(s,version=s['version']+1,overrides={**s['overrides'],key:unicodedata.normalize('NFC',text.strip())})
    validate(out)
    return out
def render(path,out,only=None):
    # Import lazily. Never contact a cloud provider or transmit user text.
    from local_tts import write
    raw=read(path)
    doc=loads(raw)
    t=validate(doc)
    profile=dict(schema=PROFILE,name='OMEGA · редагований синтетичний',version=doc['version'],clips={})
    keys=list(t if only is None else only)
    if not keys or not set(keys)<=set(t) or len(set(keys))!=len(keys):
        raise ValueError('unknown or duplicate author phrase')
    with TemporaryDirectory() as d:
        for key in keys:
            clip=Path(d)/(key+'.wav')
            write('uk',t[key],clip)
            profile['clips'][key]=dict(format='wav',source='synthetic',
                                      rights='offline eSpeak NG uk',base64=base64.b64encode(clip.read_bytes()).decode())
    return make_pack(profile,Path(out),preview=len(keys)!=len(t),author_terms=t,script_sha256=digest(raw))
def verify_edited(script,pack):
    raw=read(script)
    return verify_pack(Path(pack),author_terms=validate(loads(raw)),script_sha256=digest(raw))
def text_plan(script,provider):
    raw=read(script)
    t=validate(loads(raw))
    return dict(scope='TEXT_ONLY_NOT_SENT',provider=provider,locale='uk',voice_id=None,native_ids=None,
                author_script_sha256=digest(raw),tasks=[{'key':k,'text':v} for k,v in t.items()])
