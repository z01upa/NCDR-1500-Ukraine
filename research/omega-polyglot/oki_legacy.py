"""Dialogic hypothesis only; NOT a Siemens codec attestation or installable resource."""
import io, struct, subprocess, argparse, wave, math
from pathlib import Path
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

