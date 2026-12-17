"""Offline VOICE FACTORY source bank. No Siemens IDs, decoder or flash operations."""
import argparse, hashlib, io, json, pathlib, subprocess, tempfile, wave, zipfile
from pathlib import Path

TEXT = {
'uk': ('Поверніть ліворуч','Поверніть праворуч','Рухайтеся прямо','Тримайтеся ліворуч','Тримайтеся праворуч','Розверніться, коли це буде безпечно','Маршрут перераховано','Ви прибули до місця призначення'),
'ru': ('Поверните налево','Поверните направо','Продолжайте движение прямо','Держитесь левее','Держитесь правее','Развернитесь, когда это будет безопасно','Маршрут пересчитан','Вы прибыли в пункт назначения')}
KEYS='left right straight bear_left bear_right uturn recalculated arrived'.split()
FORMS={'uk':('метр метри метрів','кілометр кілометри кілометрів'),'ru':('метр метра метров','километр километра километров')}

def distance(lang,m):
    if type(m)!=int or m<=0 or m>999999: raise ValueError('distance')
    km=m%1000==0
    n=m//1000 if km else m
    i=2 if 11<=n%100<=14 else 0 if n%10==1 else 1 if 2<=n%10<=4 else 2
    return f'Через {n} {FORMS[lang][km].split()[i]}'

def phrases(lang):
    p=dict(zip(KEYS,TEXT[lang],strict=True))
    result={k:v+'.' for k,v in p.items()}
    for m in (50,100,200,300,500,800,1000,2000,5000):
        for k in KEYS[:6]:
            result[f'{k}_{m}m']=distance(lang,m)+' '+p[k].lower()+'.'
    return result

def inspect_audio(data):
    if len(data)<44 or int.from_bytes(data[4:8],'little')+8!=len(data): raise ValueError('RIFF size')
    with wave.open(io.BytesIO(data)) as w:
        rate=w.getframerate()
        size=w.getnframes()
        if w.getnchannels()!=1 or w.getsampwidth()!=2 or not 8000<=rate<=96000 or not rate//10<=size<=30*rate:
            raise ValueError('expected mono PCM16, 8–96 kHz, 0.1–30 s')
        pcm=w.readframes(size+1)
        if len(pcm)!=2*size or not any(pcm): raise ValueError('truncated or silent')
    return {'sha256':hashlib.sha256(data).hexdigest(),'frames':size,'rate_hz':rate}

def synth(lang,text,path,engine):
    if engine=='loader':
        import local_tts
        return local_tts.write(lang,text,path)
    if engine=='say':
        voice={'uk':'Lesya','ru':'Milena'}[lang]
        listing=subprocess.check_output(['say','-v','?'],text=True)
        if not any(s.startswith(voice+' ') and s.split()[1].startswith(lang+'_') for s in listing.splitlines()):
            raise ValueError('missing installed voice '+voice)
        args=['say','-v',voice,'--file-format=WAVE','--data-format=LEI16@22050','-o',str(path),text]
    else:
        listing=subprocess.check_output(['espeak-ng','--voices'],text=True)
        if not any(len(s.split())>1 and s.split()[1]==lang for s in listing.splitlines()): raise ValueError('missing '+lang)
        args=['espeak-ng','-v',lang,'-w',str(path),text]
    subprocess.run(args,check=True,timeout=30)

def make(lang,clips):
    if set(clips)!=set(phrases(lang)): raise ValueError('incomplete inventory')
    rows={k:{'text':t,**inspect_audio(clips[k])} for k,t in phrases(lang).items()}
    if len({r['rate_hz'] for r in rows.values()})!=1: raise ValueError('mixed rates')
    if len({r['sha256'] for r in rows.values()})!=len(rows): raise ValueError('duplicate recordings')
    return json.dumps(dict(stage='SOURCE_ONLY',language=lang,siemens_ids=None,clips=rows),
                      ensure_ascii=False,sort_keys=True,indent=2).encode()

def build(lang,src,dest):
    if Path(dest).suffix!='.zip': raise ValueError('source bank must end in .zip')
    clips={k:(Path(src)/(k+'.wav')).read_bytes() for k in phrases(lang)}
    manifest=make(lang,clips)
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w') as z:
        for k,b in [('source.json',manifest)]+[(k+'.wav',clips[k]) for k in sorted(clips)]:
            z.writestr(zipfile.ZipInfo(k),b,compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    with open(dest,'xb') as f: f.write(buf.getvalue())

def verify(lang,path):
    with zipfile.ZipFile(path) as z:
        if sorted(z.namelist())!=sorted(['source.json']+[k+'.wav' for k in phrases(lang)]): raise ValueError('unexpected inventory')
        if any(i.file_size>6000000 for i in z.infolist()): raise ValueError('entry size')
        if make(lang,{k:z.read(k+'.wav') for k in phrases(lang)})!=z.read('source.json'): raise ValueError('manifest mismatch')
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

if __name__=='__main__':
    a=argparse.ArgumentParser()
    a.add_argument('command',choices=['script','build','tts','verify'])
    a.add_argument('language',choices=TEXT)
    a.add_argument('path',nargs='?',type=Path)
    a.add_argument('--src',type=Path)
    a.add_argument('--engine',choices=['say','espeak-ng','loader'],default='espeak-ng')
    x=a.parse_args()
    if x.command=='script': print(json.dumps(phrases(x.language),ensure_ascii=False,indent=2))
    else:
        if not x.path: a.error('specify output or input source .zip')
        if x.command=='tts':
            with tempfile.TemporaryDirectory() as d:
                for key,t in phrases(x.language).items(): synth(x.language,t,Path(d)/(key+'.wav'),x.engine)
                build(x.language,d,x.path)
        if x.command=='build':
            if not x.src: a.error('--src required')
            build(x.language,x.src,x.path)
        print('SOURCE_ONLY',verify(x.language,x.path))
