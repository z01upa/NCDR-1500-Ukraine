"""Dialogic hypothesis only; NOT a Siemens codec attestation or installable resource."""
import io, struct, subprocess, argparse, wave, math
from pathlib import Path
from voice import inspect_audio
STEP=(16,17,19,21,23,25,28,31,34,37,41,45,50,55,60,66,73,80,88,97,107,118,130,143,157,173,190,209,230,253,279,307,337,371,408,449,494,544,598,658,724,796,876,963,1060,1166,1282,1411,1552)

def encode(samples):
    out=bytearray()
    pred=index=0
    for i,s in enumerate(samples):
        diff=(s>>4)-pred
        step=STEP[index]
        sign=8 if diff<0 else 0
        left=abs(diff)
        mag=0
        for j in range(3):
            if left>=step>>j:
                left-=step>>j
                mag|=4>>j
        delta=(2*mag+1)*step>>3
        pred=max(-2048,min(2047,pred+(-delta if sign else delta)))
        index=max(0,min(48,index+(-1,-1,-1,-1,2,4,6,8)[mag]))
        if i%2: out[-1]|=mag|sign
        else: out.append((mag|sign)<<4)
    return bytes(out)

def wrap(b):
    fmt=struct.pack('<HHIIHHH',16,1,17640,8820,1,4,0)
    return b'RIFF'+struct.pack('<I',38+len(b))+b'WAVEfmt '+struct.pack('<I',18)+fmt+b'data'+struct.pack('<I',len(b))+b

def pcm(data,decoder=False):
    args=['ffmpeg','-v','error']
    if decoder: args+=['-c:a','adpcm_ima_oki']
    raw=subprocess.run(args+['-i','pipe:0','-ar','17640','-ac','1','-f','s16le','pipe:1'],input=data,check=True,stdout=subprocess.PIPE).stdout
    return struct.unpack('<%dh'%(len(raw)//2),raw)

def convert(data):
    inspect_audio(data)
    x=pcm(data)
    blob=encode(x+(0,)*(-len(x)%8))
    if len(blob)+4>131072: raise ValueError('token too long')
    y=pcm(wrap(blob),True)
    if len(y)!=2*len(blob): raise ValueError('decoder length')
    score=10*math.log10(sum(n*n for n in x)/max(1,sum((a-b)**2 for a,b in zip(x,y))))
    if score<10: raise ValueError('Dialogic roundtrip SNR %.2f'%score)
    return blob,score

if __name__=='__main__':
    a=argparse.ArgumentParser()
    a.add_argument('wav',type=Path)
    a.add_argument('raw',type=Path)
    args=a.parse_args()
    blob,score=convert(args.wav.read_bytes())
    with args.raw.open('xb') as f: f.write(blob)
    print('DIALOGIC_HYPOTHESIS_ONLY',len(blob),'bytes; ffmpeg SNR',round(score,2),'dB')
