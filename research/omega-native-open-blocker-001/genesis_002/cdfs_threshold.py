"""Read-only original ISO control, exact stock CDFS arithmetic and early path selection."""
from argparse import ArgumentParser
from pathlib import Path
from struct import pack
import json
import sys

DEFAULT = Path(__file__).resolve().parent.parent


def run(iso, root, rom):
    sys.path.insert(0, str(root/'genesis_001'))
    from physical_witness import STOCK, StockISO, ROW, S, need, digest
    from native_physical import vm_support
    cdfs, _, _, _, _, stack = vm_support(root, root/'one_road', rom)
    pos = 0x16000000
    with iso.open('rb') as f:
        disc = StockISO(f)
        mp0 = disc.entries(disc.entries(disc.root)['DB'])['BNLZ.MP0']
        _, lsn, filesize, *_ = mp0
        ordinal = 80
        *_, off, logical, stored = ROW.unpack(disc.file(mp0,114+ROW.size*ordinal,ROW.size))
        need((lsn,off,logical,stored)==(68685,18686688,21578,12740),'unexpected p80')
        seam = 6*S-off%S
        cases = []
        for n in (seam-1,seam,seam+1,stored):
            def setup(v):
                v.put(pos,pack('<I',off))
                v.put(stack+0x44,pack('<I',n))
            v=cdfs()
            v.run(b'',entry=0x874422,stop_at=0x874446,abi={'r13':pos,'r9':lsn},
                  allowed=(0x874422,0x874444),setup=setup,budget=40)
            first, count = (v.regs()[k] for k in ('r10','r9'))
            physical_min = (off+n-1)//S-off//S+1
            need((first,count)==(lsn+off//S,(off+n)//S-off//S+1),'unexpected native arithmetic')
            stop = 0x872E2C if count <= 6 else 0x872F98
            w=cdfs()
            # No active volume or device inputs evaluated in this prefix. Do not invoke either path.
            w.run(b'',entry=0x872E04,stop_at=stop,abi={'r5':first,'r6':count},
                  allowed=(0x872E04,0x872F9A),budget=40)
            if count>6:
                # Same invocation pattern, run further along direct branch; stop before imported disk call
                # would require genuine caller/descriptor state. Disassemble the target, do not fake a device.
                need(w.regs()['r12']==0 and w.regs()['r9']==0xFFFFFFFF,'not first direct attempt')
            cases.append(dict(file_offset=off,requested_byte_count=n,physical_minimum_sectors=physical_min,
                stock_first_sector=first,stock_request_sectors=count,arithmetic_steps=v.steps,
                path_stop=hex(stop),branch_steps=w.steps,offline_sha256=digest(disc.file(mp0,off,n))))
    return dict(scope='two isolated unchanged CDFS prefixes; independent ISO reader supplies measurement only',
                original_iso_sha256=STOCK,member='DB/BNLZ.MP0',parcel=ordinal,
                filesize=filesize,cases=cases,live_volume=False,live_file_read=False,release='NO_GO')


if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    p.add_argument('iso',type=Path)
    p.add_argument('decoded_rom_directory',type=Path)
    p.add_argument('--root',type=Path,default=DEFAULT)
    a=p.parse_args()
    print(json.dumps(run(a.iso,a.root,a.decoded_rom_directory),sort_keys=True,indent=2))
