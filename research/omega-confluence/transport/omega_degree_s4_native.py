"""Replay isolated stock S4 long-head candidate enumeration using a local pinned module."""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from tools.s4_field_291 import replay, extract, SH4

def trial(rom,d):
    raw=struct.pack('<HH',d,0)+struct.pack('<'+'H'*d,*range(1,d+1))+bytes(16-2*d)
    a=replay(rom,raw)['keys']
    change=bytearray(raw)
    struct.pack_into('<H',change,4+2*(d-1),184)
    b=replay(rom,bytes(change))['keys']
    fill=bytearray(raw)
    fill[4+2*d:]=bytes([237])*(16-2*d)
    if not (a==list(range(1,d+1)) and b==a[:-1]+[184] and replay(rom,fill)['keys']==a):
        raise ValueError('long-head differential failed')
    return dict(degree=d,output_count=len(a),active_last_slot_diff=True,
        inactive_tail_ignored=True,record_sha256=hashlib.sha256(raw).hexdigest())

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('module_root',type=Path)
    rom=extract(p.parse_args().module_root)
    print(json.dumps(dict(native_controls=[trial(rom,d) for d in (5,6,7)],
      firmware_sha256=SH4,scope='isolated candidate enumeration; no native route or full-map acceptance',
      release='NO_GO'),sort_keys=True,indent=2))
