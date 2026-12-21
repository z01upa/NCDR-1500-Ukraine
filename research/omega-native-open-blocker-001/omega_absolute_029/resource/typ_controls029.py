"""Reject valid-shaped but semantically wrong author companions, or the matching bytes from another edition."""
import argparse,json,tempfile
from pathlib import Path
from domains029 import deps,need,pin,js
from literal_typ029 import build,verify,read
def controls(base,sources):
    with tempfile.TemporaryDirectory() as td:
        td=Path(td);results={};paths=[];dig=[]
        for i,d in enumerate(sources):
            manifest=next(d/k for k in ('SEARCH.json','EDITION.json') if (d/k).is_file());dig.append(pin(manifest));p=td/f'{i}.NON_DRIVABLE.zip1';paths.append(p);results[str(i)]=build(base,d,dig[-1],p)
        wr,r,prefix,words=read(base,sources[0],dig[0]);raw=r.unpack_physical(paths[0].read_bytes())[0]
        mutated=bytearray(raw);mutated[107:113]=b'STREET';bad=td/'bad.NON_DRIVABLE.zip1';bad.write_bytes(wr.wrap_zip1(bytes(mutated)))
        rejected={}
        for lab,p in [('nonempty_suffix_changes_wire_full_name',bad),('other_valid_edition',paths[1])]:
            try:verify(base,sources[0],dig[0],p)
            except ValueError as e:rejected[lab]=str(e)
            else:raise ValueError('unexpected acceptance '+lab)
    return {'builds':results,'valid_shaped_negatives':rejected,'claim':'one explicitly empty suffix only, not native TYP, glyph or TYP for full new catalogues','outside_denominator_12':True}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('sources',nargs=2,type=Path);a=p.parse_args();print(json.dumps(controls(a.base,a.sources),indent=2))
