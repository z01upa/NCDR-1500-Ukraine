"""Rehash corrupted inner records: manifest checksum alone is not the reason for these refusals."""
import argparse,json,shutil,struct,tempfile
from pathlib import Path
from search028 import hp,need,js,name,verify
def exercise(repo,archive,mp,directories):
    a,b=directories;control={}
    with tempfile.TemporaryDirectory() as t:
        root=Path(t)/'bad.NON_DRIVABLE'
        def probe(label,fun,src=a):
            shutil.copytree(src,root)
            m=json.loads((root/'SEARCH.json').read_bytes());fun(root,m)
            for fn in m['files']:
                p=root/fn;m['files'][fn]={'bytes':p.stat().st_size,'sha256':hp(p)}
            (root/'SEARCH.json').write_text(js(m)+'\n')
            try:verify(repo,archive,mp,root,hp(root/'SEARCH.json'))
            except ValueError as e:control[label]=str(e)
            else:raise AssertionError('accepted '+label)
            shutil.rmtree(root)
        def extent(root,m):
            p=root/name('RD');raw=bytearray(p.read_bytes());struct.pack_into('<i',raw,102,1+struct.unpack_from('<i',raw,102)[0]);p.write_bytes(raw)
        def swap(root,m):shutil.copyfile(b/name('RL'),root/name('RL'))
        probe('RD_bbox_changed_manifest_recomputed',extent)
        probe('foreign_RL_manifest_recomputed',swap)
        probe('declare_native_without_evidence',lambda d,m:m.update(native=True))
    return control
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(k,type=Path) for k in ('repo','archive','mp','a','b')];q=p.parse_args()
    print(js(exercise(q.repo,q.archive,q.mp,(q.a,q.b))))
