"""Language-neutral PCM16 -> independently verified lab OKI tokens."""
import argparse,hashlib,io,json,math,re,struct,wave,zipfile
from pathlib import Path
from oki_legacy import encode
RATE=17640
LIMIT=131072-4
def mean(a,b):
    return (a+b)//2

def read(data):
    if len(data)<44 or len(data)>30_000_000 or data[:4]!=b'RIFF' or int.from_bytes(data[4:8],'little')!=len(data)-8:
        raise ValueError('invalid RIFF container')
    with wave.open(io.BytesIO(data)) as w:
        rate,n,ch=w.getframerate(),w.getnframes(),w.getnchannels()
        if not (8000<=rate<=96000 and rate//10<=n<=14*rate and ch in (1,2) and w.getsampwidth()==2):
            raise ValueError('expected PCM16 mono/stereo, 8-96 kHz, 0.1-14 s')
        pcm=w.readframes(n+1)
    x=struct.unpack('<%dh'%(n*ch),pcm)
    if any(v in (-32768,32767) for v in x): raise ValueError("clipped source channel")
    if ch==2: x=tuple(map(mean,x[::2],x[1::2]))
    return x,rate

def resample(x,rate):
    if rate==RATE: return x
    # Downsampling: integrate exact integer-domain source intervals.
    # Upsampling: fixed-phase linear interpolation. No library or floating coefficients.
    count=max(1,len(x)*RATE//rate)
    if rate<RATE:
        out=[]
        for i in range(count):
            j,f=divmod(i*rate,RATE)
            out.append(((RATE-f)*x[j]+f*x[min(j+1,len(x)-1)]+RATE//2)//RATE)
        return tuple(out)
    out=[]
    for i in range(count):
        start=i*rate; end=start+rate
        a=start//RATE; b=(end-1)//RATE
        total=sum(x[j]*(min(end,(j+1)*RATE)-max(start,j*RATE)) for j in range(a,b+1))
        out.append((total+rate//2)//rate)
    return tuple(out)

def decode(b):
    # Independent decoder state; uses fixed Dialogic step widths.
    steps=(16,17,19,21,23,25,28,31,34,37,41,45,50,55,60,66,73,80,88,97,107,118,130,143,157,173,190,209,230,253,279,307,337,371,408,449,494,544,598,658,724,796,876,963,1060,1166,1282,1411,1552)
    state=0; index=0; out=[]
    adjustment=(-1,-1,-1,-1,2,4,6,8)
    for byte in b:
        for code in (byte//16,byte%16):
            magnitude=code%8
            d=steps[index]*(1+2*magnitude)//8
            state=min(2047,max(-2048,state+(d if code<8 else -d)))
            index=min(48,max(0,index+adjustment[magnitude]))
            out.append(state*16)
    return out

def metrics(ref,blob):
    if not blob or len(blob)%4 or len(blob)>LIMIT or len(blob)*2-len(ref) not in range(8): raise ValueError('invalid duration/alignment/capacity')
    dec=decode(blob)[:len(ref)]
    energy=sum(x*x for x in ref)
    rms=math.sqrt(energy/len(ref))
    peak=max(map(abs,ref))
    clips=sum(x in (-32768,32767) for x in ref)
    rawcl=sum(x in (-32768,32752) for x in dec)
    snr=10*math.log10(max(1,energy)/max(1,sum((a-b)**2 for a,b in zip(ref,dec))))
    if rms<40 or clips or rawcl>max(2,len(ref)//1000) or snr<10:
        raise ValueError(f'quality gate: rms={rms:.2f} peak={peak} input_clips={clips} decoded_clips={rawcl} snr_db={snr:.2f}')
    return dict(rate_hz=RATE, duration_s=round(len(ref)/RATE,6),peak_pcm16=peak,rms_pcm16=round(rms,3),source_clips=clips,decoded_clips=rawcl,snr_db=round(snr,3),sha256=hashlib.sha256(blob).hexdigest())

def source(p):
    x,r=read(p.read_bytes())
    if any(v in (-32768,32767) for v in x): raise ValueError('clipped source')
    return resample(x,r)

def compile_token(x):
    b=encode(x+(0,)*(-len(x)%8))
    return b,metrics(x,b)

def main():
    p=argparse.ArgumentParser()
    sub=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('encode','verify'):
        s=sub.add_parser(cmd); s.add_argument('wav',type=Path); s.add_argument('token',type=Path)
    b=sub.add_parser('bank'); b.add_argument('manifest',type=Path); b.add_argument('bank',type=Path)
    a=p.parse_args()
    scope='LAB_DIALOGIC_ONLY'
    if a.cmd=='bank':
        if a.bank.suffix!=".zip": p.error("bank output must be a .zip")
        m=json.loads(a.manifest.read_bytes()); label=m['language']; names=m['clips']
        if not isinstance(label,str) or not re.fullmatch(r'[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*',label): raise ValueError('invalid locale label')
        if not isinstance(names,list) or not names or len(names)>200 or len(set(names))!=len(names) or not all(re.fullmatch(r'[A-Za-z0-9_-]{1,64}',s) for s in names): raise ValueError('invalid clip labels')
        rows={}
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,'w') as z:
            for name in sorted(names):
                tok,row=compile_token(source(a.manifest.with_name(name+'.wav')))
                z.writestr(zipfile.ZipInfo(name+'.voxlab'),tok); rows[name]=row
            report=dict(scope=scope,language=label,clips=rows)
            z.writestr(zipfile.ZipInfo('quality.json'),json.dumps(report,sort_keys=True))
        with a.bank.open('xb') as f: f.write(buf.getvalue())
    else:
        if a.token.suffix!=".voxlab": p.error("token must be a .voxlab")
        x=source(a.wav)
        if a.cmd=='encode':
            tok,row=compile_token(x)
            with a.token.open('xb') as f: f.write(tok)
        else: row=metrics(x,a.token.read_bytes())
        report=dict(scope=scope,**row)
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__':
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, wave.Error, EOFError, struct.error) as exc:
        raise SystemExit(f'LAB_DIALOGIC_ONLY: {exc}')
