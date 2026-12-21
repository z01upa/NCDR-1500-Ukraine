"""Run two clean bound civic builds, reject five independent changed body files."""
import argparse,json,shutil
from pathlib import Path
import wire_binding_026 as w
import resource_terms_026 as t

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('geo','historical','fields','archive','newdir'):p.add_argument(n,type=Path)
    a=p.parse_args();work=a.newdir;work.mkdir()
    inp=(a.geo,a.historical,a.fields,a.archive)
    paths=[work/(x+'.NON_DRIVABLE') for x in ('A','B')]
    runs=[w.build(*inp,path) for path in paths]
    if runs[0]!=runs[1] or any((paths[0]/n.name).read_bytes()!=n.read_bytes() for n in paths[1].iterdir()):raise RuntimeError('different generations')
    rejected={}
    for role in w.ROLES:
        n=role+'.fragment'; f=work/'mutated.NON_DRIVABLE'
        shutil.copytree(paths[0],f);v=f/n;b=bytearray(v.read_bytes());b[-1]^=1;v.write_bytes(b)
        try:w.verify(*inp,f)
        except ValueError as e:rejected[role]=str(e)
        else:raise RuntimeError('mutated body accepted: '+role)
        finally:shutil.rmtree(f)
    view=w.verify(*inp,paths[0])
    print(json.dumps({'twins_byte_equal':True,'inventory':{f.name:{'bytes':f.stat().st_size,'sha256':t.hfile(f)} for f in paths[0].iterdir()},
          'accepted':view,'changed_bodies_rejected':rejected},ensure_ascii=False,indent=2,sort_keys=True))
if __name__=='__main__':main()
