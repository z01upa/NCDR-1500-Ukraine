"""Independent offline voice studio. This tool cannot build or install Siemens voice media."""
import argparse
from array import array
import base64
from hashlib import sha256
from io import BytesIO
import json
import math
from pathlib import Path
import re
import shutil
from struct import unpack_from
import subprocess
import sys
import wave
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'omega-voice'))
from voice import phrases,inspect_audio

RATE=22050
LIMIT=4_000_000
PROJECT_LIMIT=32_000_000
CLIP_SECONDS=10
SCOPE='OMEGA_SOURCE_ONLY_NO_GO'
PROFILE='omega-voice-studio-profile-1'
DEMO=('left_200m','bear_right','roundabout_2','recalculated','arrived')
KINDS={'self_recording','authorized_model','licensed_voice','authorized_recording','synthetic'}
WORDS={50:'п’ятдесят метрів',100:'сто метрів',200:'двісті метрів',300:'триста метрів',
       500:'п’ятсот метрів',800:'вісімсот метрів',1000:'один кілометр',
       2000:'два кілометри',5000:'п’ять кілометрів'}
EXTRA={
 'arrived_left':'Ви прибули. Пункт призначення ліворуч.',
 'arrived_right':'Ви прибули. Пункт призначення праворуч.',
 'ahead_left':'Попереду поворот ліворуч.', 'ahead_right':'Попереду поворот праворуч.',
 'exit_left':'Скористайтеся з’їздом ліворуч.', 'exit_right':'Скористайтеся з’їздом праворуч.',
 'junction_left':'На розв’язці тримайтеся ліворуч.', 'junction_right':'На розв’язці тримайтеся праворуч.',
 'enter_roundabout':'В’їдьте на кругове перехрестя.', 'leave_roundabout':'Виїжджайте з кільця.',
 'later_1500_right':'Через півтора кілометра поверніть праворуч.',
 'later_1500_left':'Через півтора кілометра поверніть ліворуч.',
 'gps_lost':'Сигнал GPS втрачено.', 'gps_restored':'Сигнал GPS відновлено.',
 'route_lost':'Ви відхилилися від маршруту.', 'recalculating':'Перераховую маршрут.',
 'route_unavailable':'Не вдалося розрахувати маршрут.', 'position_unknown':'Поточне положення невідоме.',
 **{f'roundabout_{i}':f'На кільцевому перехресті скористайтеся {w} з’їздом.'
    for i,w in enumerate(('першим','другим','третім','четвертим'),1)},
}
def catalog():
    return {**{k:re.sub(r'^Через (\d+) (?:метр\w*|кілометр\w*)',
                         lambda m: 'Через '+WORDS[int(k.rsplit('_',1)[1][:-1])],text)
               for k,text in phrases('uk').items()},**EXTRA}

def digest(v):
    return sha256(v).hexdigest()
def read(path,max_size):
    if not path.is_file() or not 0<path.stat().st_size<=max_size:
        raise ValueError('file missing or beyond laboratory limit')
    out=path.read_bytes()
    if not 0<len(out)<=max_size:
        raise ValueError('file changed during read')
    return out
def unique(pairs):
    result=dict(pairs)
    if len(result)!=len(pairs):
        raise ValueError('duplicate JSON key')
    return result
def load_json(raw):
    return json.loads(raw,object_pairs_hook=unique)
def kind(raw):
    if len(raw)>=44 and raw[:4]==b'RIFF' and raw[8:12]==b'WAVE':
        if unpack_from('<I',raw,4)[0]+8!=len(raw):
            raise ValueError('RIFF extent mismatch')
        return 'wav'
    if len(raw)>16 and (raw[:3]==b'ID3' or (raw[0]==255 and raw[1]&224==224)):
        return 'mp3'
    raise ValueError('not a supported RIFF/WAVE or MP3; raw DAT/LANGDATA decoding is not verified')

def wav_header(data):
    if kind(data)!='wav':
        raise ValueError('expected RIFF/WAVE')
    p=12
    fmt=length=None
    while p+8<=len(data):
        tag=data[p:p+4]; n=unpack_from('<I',data,p+4)[0]; end=p+8+n
        if end>len(data):raise ValueError('RIFF chunk extent')
        if tag==b'fmt ':
            if fmt is not None or n<16:raise ValueError('bad fmt chunk')
            fmt=unpack_from('<HHIIHH',data,p+8)
        if tag==b'data':
            if length is not None or n==0:raise ValueError('bad data chunk')
            length=n
        p=end+(n&1)
    # Some WAV tools omit the terminal alignment byte for odd-sized final data chunks.
    if p not in (len(data),len(data)+1) or fmt is None or length is None:
        raise ValueError('missing or invalid RIFF chunks')
    tag,ch,rate,byte_rate,block,bits=fmt
    if tag not in (1,3,16) or not 1<=ch<=2 or not 8000<=rate<=96000 or block<=0 or byte_rate<=0:
        raise ValueError('WAV profile not supported; only PCM, float PCM or declared wrapped OKI')
    return dict(format_tag=tag,channels=ch,rate_hz=rate,byte_rate=byte_rate,block_align=block,
                bits=bits,data_bytes=length,reported_codec={1:'PCM',3:'float PCM',16:'RIFF Dialogic OKI tag'}[tag])

def stock_structure(data):
    if not 1940<len(data)<=2_000_000:
        raise ValueError('wrong original container size')
    if unpack_from('<I',data,4)[0]==1940:
        endian='<'; profile='INSTALLED_LANGDATA_STRUCTURE'; name=None
    elif unpack_from('>I',data,4)[0]==1940 and re.fullmatch(rb'[A-Z0-9]{8}',data[12:20]) and data[20]==0:
        endian='>'; profile='OPTICAL_VOICE_DAT_STRUCTURE'; name=data[12:20].decode('ascii')
    else:
        raise ValueError('unknown read-only structure')
    start,n=unpack_from(endian+'II',data,4)
    offsets=unpack_from(endian+'128I',data,64)
    if start!=1940 or not 1<=n<=127:
        raise ValueError('wrong observed slot count')
    terminal=offsets[n]
    if (offsets[0]!=1940 or not 1940<terminal<=len(data) or any(offsets[n+1:])
            or (endian=='<' and terminal!=len(data))
            or (endian=='>' and terminal!=len(data) and not (name=='D2IMNHOC' and
                 terminal==696332 and len(data)==1048576 and
                 digest(data)=='1dcabcad597178d0fc3c02b9c91cb5a703dc8ef55991ddddbc9a33e7c9dc2dbb'))):
        raise ValueError('wrong observed original boundary')
    sizes=[b-a for a,b in zip(offsets[:n],offsets[1:n+1],strict=True)]
    if min(sizes)<=0 or any(s%2 for s in sizes) or max(data[704:960])>n:
        raise ValueError('invalid structural slots')
    return dict(format=profile,embedded_name=name,byte_order='little' if endian=='<' else 'big',
                lengths_bytes=sizes,offsets=offsets[:n+1],opaque_after_terminal_bytes=len(data)-terminal,slot_ordinals_only=True,
                native_ids=None,codec=None,exportable_audio=False,sha256=digest(data))

def inventory(manifest):
    rows=manifest['discs']
    expected={f'CD_{n}' for n in (7178,7182,7183,7184,7185,7186,7187,7188,7190)}
    if len(rows)!=9 or {r['disc'] for r in rows}!=expected:
        raise ValueError('expected nine-disc inventory')
    sets={}
    for disc in rows:
        files=disc['inventory']
        all_rows=[x for x in files if x['path'].startswith('VOICE/')]
        if len(all_rows)!=8 or len({x['path'] for x in all_rows})!=8:
            raise ValueError('unexpected VOICE directory inventory')
        sets[disc['disc']]=sorted((f['path'],f['bytes'],f['sha256']) for f in all_rows)
    distinct={tuple(x) for x in sets.values()}
    return dict(discs={k:len(v) for k,v in sets.items()},entries=sum(map(len,sets.values())),
                identical_paths_sizes_and_hashes=len(distinct)==1,
                distinct_payload_hashes=len({x[2] for v in sets.values() for x in v}),
                scope='PRIOR_EXACT_DISC_INVENTORIES_NOT_RUNTIME_PLAYBACK')

def ffdecode(raw):
    fmt=kind(raw)
    if fmt=='wav':wav_header(raw)
    if not shutil.which('ffmpeg'):
        raise ValueError('install FFmpeg for local decoding')
    p=subprocess.run(['ffmpeg','-v','error','-nostdin','-protocol_whitelist','pipe',
                      '-f',fmt,'-i','pipe:0','-map','0:a:0','-t',str(CLIP_SECONDS+1),
                      '-ac','1','-ar',str(RATE),'-c:a','pcm_s16le','-f','s16le','pipe:1'],
                     input=raw,capture_output=True,timeout=18,check=True)
    if len(p.stdout)%2 or len(p.stdout)>2*RATE*CLIP_SECONDS:
        raise ValueError('clip exceeds studio duration limit')
    out=array('h');out.frombytes(p.stdout)
    if sys.byteorder!='little':out.byteswap()
    if len(out)<RATE//10:
        raise ValueError('clip too short')
    return out

def normalize(a):
    used=[i for i,x in enumerate(a) if abs(x)>=185] # approx. −45 dBFS absolute threshold
    if not used:raise ValueError('silent or inaudible clip')
    left=max(0,used[0]-RATE*3//100)
    right=min(len(a),used[-1]+1+RATE*5//100)
    a=a[left:right]
    if len(a)<RATE//10:
        raise ValueError('insufficient speech duration after trim')
    peak=max(map(abs,a))
    rms=math.sqrt(sum(x*x for x in a)/len(a))
    gain=min(2.0,3276.8/rms,28835/peak) # −20 dBFS RMS target, peak headroom, no clipping
    out=array('h',(round(x*gain) for x in a))
    if sys.byteorder!='little':out.byteswap()
    b=BytesIO()
    with wave.open(b,'wb') as w:
        w.setparams((1,2,RATE,0,'NONE','PCM'))
        w.writeframes(out.tobytes())
    return b.getvalue(),dict(trim_start_samples=left,gain_db=round(20*math.log10(gain),2))

def approved(name):
    return type(name) is str and 0<len(name)<=80 and bool(name.strip()) and all(ord(x)>=32 for x in name)
def validate_profile(p):
    if (type(p) is not dict or p.get('schema')!=PROFILE or not approved(p.get('name'))
            or type(p.get('version')) is not int or not 1<=p['version']<=100000
            or type(p.get('clips')) is not dict or not set(p['clips'])<=set(catalog())):
        raise ValueError('invalid profile or unknown editorial phrase ID')
    for k,v in p['clips'].items():
        if (type(v) is not dict or set(v)!={'format','source','rights','base64'}
                or v['source'] not in KINDS or not approved(v['rights'])
                or v['format'] not in ('wav','mp3') or type(v['base64']) is not str
                or len(v['base64'])>4*((LIMIT+2)//3)):
            raise ValueError(f'{k}: invalid local authorization or clip')
    return p

def decode_entry(entry):
    raw=base64.b64decode(entry['base64'],validate=True)
    if not 0<len(raw)<=LIMIT or kind(raw)!=entry['format']:
        raise ValueError('file does not match declared type')
    return raw

def verified_author_terms(terms,script_sha256):
    if terms is None and script_sha256 is None:
        return catalog()
    if (type(terms) is not dict or set(terms)!=set(catalog()) or
            any(type(v) is not str or not v or len(v)>180 for v in terms.values()) or
            type(script_sha256) is not str or not re.fullmatch('[0-9a-f]{64}',script_sha256)):
        raise ValueError('exact author catalogue and detached script pin required')
    return terms

def make_pack(profile,path,*,preview=False,author_terms=None,script_sha256=None):
    validate_profile(profile)
    if path.suffix!='.zip' or path.exists():
        raise ValueError('a new laboratory .zip path is required')
    terms=verified_author_terms(author_terms,script_sha256)
    missing=sorted(set(terms)-set(profile['clips']))
    if not profile['clips'] or (missing and not preview):
        raise ValueError(f'missing {len(missing)} phrases; --preview only for an incomplete lab export')
    files={}
    rows={}
    for key,entry in sorted(profile['clips'].items()):
        raw=decode_entry(entry)
        out,norm=normalize(ffdecode(raw))
        files[key]=out
        rows[key]=dict(text=terms[key],native_id=None,input_sha256=digest(raw),
                       source=entry['source'],rights_ref=entry['rights'],**inspect_audio(out),**norm)
    manifest=dict(scope=SCOPE,native_accepted=False,name=profile['name'],version=profile['version'],
                  missing=missing,complete_author_dictionary=not missing,clips=rows)
    if script_sha256 is not None:manifest['author_script_sha256']=script_sha256
    def put(z,n,b):
        z.writestr(ZipInfo(n),b,compress_type=ZIP_DEFLATED,compresslevel=9)
    with ZipFile(path,'x') as z:
        put(z,'manifest.json',json.dumps(manifest,sort_keys=True,ensure_ascii=False,indent=2).encode())
        for k,b in files.items():put(z,k+'.wav',b)
    return verify_pack(path,author_terms=author_terms,script_sha256=script_sha256)

def verify_pack(path,*,author_terms=None,script_sha256=None):
    with ZipFile(path) as z:
        names=z.namelist()
        if (len(names)!=len(set(names)) or any(i.file_size>LIMIT for i in z.infolist())
                or sum(i.file_size for i in z.infolist())>50_000_000):
            raise ValueError('unsafe archive size or duplicate member')
        man=load_json(z.read('manifest.json')); clips=man['clips']; terms=verified_author_terms(author_terms,script_sha256)
        if (man.get('author_script_sha256')!=script_sha256 or man.get('scope')!=SCOPE or man.get('native_accepted') is not False
                or not 0<len(clips)<=len(terms) or not set(clips)<=set(terms)
                or set(names)!={'manifest.json'}|{k+'.wav' for k in clips}
                or man['missing']!=sorted(set(terms)-set(clips))
                or man['complete_author_dictionary'] is not (not man['missing'])):
            raise ValueError('invalid laboratory manifest')
        for k,c in clips.items():
            if c['text']!=terms[k] or c['native_id'] is not None:
                raise ValueError('unexpected phrase or alleged native ID')
            result=inspect_audio(z.read(k+'.wav'))
            if any(c[f]!=v for f,v in result.items()) or result['rate_hz']!=RATE or result['frames']>RATE*CLIP_SECONDS:
                raise ValueError('clip extent or checksum mismatch')
    return dict(scope=SCOPE,native_accepted=False,sha256=digest(path.read_bytes()),clips=len(clips),
                missing=len(man['missing']))

def job_plan(provider):
    return dict(scope='TEXT_ONLY_NOT_SENT',locale='uk',provider=provider,
                secret=None,voice_id=None,native_ids=None,
                tasks=[{'key':k,'text':v} for k,v in catalog().items()])

def main():
    a=argparse.ArgumentParser(description=__doc__)
    modes=a.add_subparsers(dest='mode',required=True)
    for name in ('inspect','inventory','stock-index','verify','wav','compile'):
        p=modes.add_parser(name);p.add_argument('input',type=Path)
        if name in ('wav','compile'):p.add_argument('output',type=Path)
        if name=='compile':p.add_argument('--preview',action='store_true')
    p=modes.add_parser('tts-plan')
    p.add_argument('provider',choices=('elevenlabs','local','other'))
    x=a.parse_args()
    try:
        if x.mode=='inspect':
            raw=read(x.input,LIMIT);fmt=kind(raw)
            result={'format':fmt,'sha256':digest(raw),'bytes':len(raw),'container_metadata_only':True,
                    **(wav_header(raw) if fmt=='wav' else {})}
        elif x.mode=='wav':
            if x.output.suffix.lower()!='.wav' or x.output.exists():
                raise ValueError('choose a new .wav path')
            b,norm=normalize(ffdecode(read(x.input,LIMIT)))
            with x.output.open('xb') as out:out.write(b)
            result=dict(scope=SCOPE,**inspect_audio(b),**norm)
        elif x.mode=='stock-index':result=stock_structure(read(x.input,2_000_000))
        elif x.mode=='inventory':result=inventory(load_json(read(x.input,10_000_000)))
        elif x.mode=='compile':result=make_pack(load_json(read(x.input,PROJECT_LIMIT)),x.output,preview=x.preview)
        elif x.mode=='verify':result=verify_pack(x.input)
        else:result=job_plan(x.provider)
        print(json.dumps(result,ensure_ascii=False,sort_keys=True,indent=2))
    except (OSError,ValueError,KeyError,TypeError,wave.Error,subprocess.SubprocessError) as e:
        a.exit(2,f'NO_GO: {e}\n')
if __name__=='__main__':
    main()
