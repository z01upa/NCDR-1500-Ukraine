"""Read-only raw-slot codec controls; outputs measurements, never OEM waveform."""
from pathlib import Path
import json
import random
from statistics import median
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from voice_tools import stock_structure
from cid_assets import digest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'omega-polyglot'))
from polycodec import decode

def run(folder):
    known=json.loads((HERE.parent/'omega-voice-studio/ORIGINAL-VOICE-STRUCTURE.json').read_bytes())['optical_direct_read_of_cd_7184']
    rng=random.Random(81297)
    flip=bytes(((i&15)<<4)|(i>>4) for i in range(256))
    summary={}
    for name,m in sorted(known.items()):
        p=folder/name
        if not p.is_file() or p.is_symlink() or p.stat().st_size>2_000_000:
            raise ValueError('missing reviewed optical DAT')
        raw=p.read_bytes()
        if digest(raw)!=m['sha256']:raise ValueError('unknown optical sample hash')
        o=stock_structure(raw)['offsets']
        stats=[[],[],[]]
        for a,b in zip(o,o[1:]):
            x=raw[a:b]
            control=list(x);rng.shuffle(control)
            for seq,rec in zip((x,x.translate(flip),bytes(control)),stats,strict=True):
                y=decode(seq)[32:]
                s=sum(n*n for n in y)
                if not y or not s:continue
                deriv=sum((l-r)**2 for l,r in zip(y,y[1:]))/s
                clip=sum(n in (-32768,32752) for n in y)/len(y)
                rec.append((deriv,clip))
        summary[name]={'structural_slots':len(o)-1,'variants':{
            k:{'median_relative_derivative':round(median(x[0] for x in r),6),
               'median_hard_clip_fraction':round(median(x[1] for x in r),6),'eligible_slots':len(r)}
            for k,r in zip(('high_first','low_first','shuffled'),stats,strict=True)}}
    return {'diagnostic':'raw OKI hypothesis, zero reset, discard 32 samples, no OEM waveform export',
            'stock_codec_confirmed':False,'native_audio_export':False,'files':summary}

if __name__=='__main__':
    print(json.dumps(run(Path(sys.argv[1])),sort_keys=True,indent=2))
