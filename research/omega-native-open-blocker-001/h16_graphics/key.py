"""Replay the stock graph-record key packer with caller-owned inputs only."""
import hashlib
import json
from pathlib import Path
import struct
import sys

def run(text_path, vm_dir):
    text = text_path.read_bytes()
    if hashlib.sha256(text).hexdigest() != '91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9':
        raise ValueError('NavigationRem revision')
    if hashlib.sha256((vm_dir/'s4_field_291.py').read_bytes()).hexdigest() != '9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8':
        raise ValueError('interpreter revision')
    sys.path.insert(0, str(vm_dir.resolve()))
    from s4_field_291 import VM, OUT
    rows = []
    for level, parcel, edge, expected in [(0,40,18,0x28012),(0,40,17,0x28011),
                                           (0,41,18,0x29012),(2,40,18,0x20028012)]:
        cpu = VM(text)
        cpu.base = 0xfd1000
        ctx = 0x16000000
        seed = level << 28 | parcel << 12 | 0xbcd
        out, _ = cpu.run(b'', entry=0x101fd18, allowed=(0x101fd18,0x101fd22),
                         stop_at=0x101fd24, abi={'r8':ctx,'r10':OUT,'r12':edge},
                         setup=lambda v: v.put(ctx+0x2c,struct.pack('<I',seed)), output_size=4)
        [key] = struct.unpack('<I',out)
        if key != expected: raise ValueError('native selector fields changed')
        rows.append(dict(level=level,parcel=parcel,edge=edge,key=f'0x{key:08x}',steps=cpu.steps))
    return dict(scope='isolated_packer_not_viewport_callback', cases=rows, release='NO_GO')

if __name__ == '__main__':
    print(json.dumps(run(Path(sys.argv[1]),Path(sys.argv[2])),sort_keys=True))
