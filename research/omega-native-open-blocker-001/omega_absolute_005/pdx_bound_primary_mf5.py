"""Compile only the primary directory of already reviewed, graph-bound rows."""
from argparse import ArgumentParser
import json
from pathlib import Path
import re

from pdx_primary_mf5 import Binding, compile_bound_primary, inflate_author_cty, require


def read_binding(path):
    def pairs(values):
        d=dict(values)
        require(len(d)==len(values),'duplicate proof field')
        return d
    raw=path.read_bytes()
    require(len(raw)<=4096,'binding extent')
    d=json.loads(raw,object_pairs_hook=pairs)
    require(type(d) is dict and set(d)==set(Binding.__annotations__) and
            all(type(k) is str and re.fullmatch(r'[a-f0-9]{64}',k) for k in d.values()),
            'four explicit upstream SHA-256 pins required')
    return Binding(**d)


def build(mode, mp0, cty, rows, binding, output):
    # No source snapshots or production filenames are writable here. The
    # entire new detached output directory is exclusive; repeat to fresh dirs.
    require(output.name.endswith('.NON_DRIVABLE.pdx-primary') and output.name!=output.suffix,
            'a detached .NON_DRIVABLE.pdx-primary directory is required')
    require(not output.exists() and not output.is_symlink(),'output already exists')
    require(mp0.stat().st_size <= 128*2**20 and cty.stat().st_size <= 64*2**20 and rows.stat().st_size <= 64*2**20,
            'lab input exceeds safety cap')
    p=cty.read_bytes()
    ix,body,r=compile_bound_primary(mode,mp0.read_bytes(),p,inflate_author_cty(p),rows.read_bytes(),
                                     read_binding(binding))
    output.mkdir(mode=0o700)
    for n,data in (('PRIMARY-INDEX.bin',ix),('UNCHANGED-REVIEWED-ROWS.bin',body),
                   ('DETACHED-PROOF.json',(json.dumps(r,sort_keys=True,indent=2)+'\n').encode())):
        with (output/n).open('xb') as f:
            f.write(data)
    return r


if __name__=='__main__':
    a=ArgumentParser(description=__doc__)
    a.add_argument('--mode',required=True,type=int,choices=(1,2))
    for k in ('mp0','cty','rows','binding','output'):
        a.add_argument('--'+k,required=True,type=Path)
    print(json.dumps(build(**vars(a.parse_args())),sort_keys=True,indent=2))
