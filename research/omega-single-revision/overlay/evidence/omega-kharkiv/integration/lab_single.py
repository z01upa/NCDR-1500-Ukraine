"""Atomic diagnostic stage with a revision lock; cannot create a CD."""
import sys,argparse,tempfile,json,os,hashlib
from pathlib import Path
from lab_metric import require
NATIVE_RESOURCES=("MP0","RT","RD","CTY","CT","CL","RL","IOF","IL","FEA","PDX","ZONE.CFG")
MP='947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2'
def sha(b):return hashlib.sha256(b).hexdigest()
def load(p):
    require(p.is_file() and not p.is_symlink(),'not an ordinary file')
    return p.read_bytes()
def main():
    p=argparse.ArgumentParser()
    p.add_argument('mode',choices=('stage','verify'))
    for name in ('out','mp0','report'):p.add_argument(name,type=Path)
    p.add_argument('report_sha256')
    p.add_argument('--runtime',type=Path)
    p.add_argument('--runtime-sha256')
    a=p.parse_args()
    require(a.out.name.endswith('.SINGLE_REVISION_LAB_ONLY') and not a.out.is_symlink(),'choose a detached output')
    raw,report=load(a.mp0),load(a.report)
    r=json.loads(report)
    require(sha(raw)==MP==r['candidate'] and len(raw)==r['bytes'] and r['release']=='NO_GO'
            and sha(report)==a.report_sha256 and r['isolated_added']==167,'wrong revision')
    blobs={'Map.NON_DRIVABLE.mp0lab':raw,'TOPOLOGY.json':report}
    states={k:dict(status='MISSING_OR_NOT_ACCEPTED',native_accepted=False) for k in NATIVE_RESOURCES}
    states['MP0'].update(status='PINNED_INDEPENDENT_STRUCTURAL_ONLY',artifact='Map.NON_DRIVABLE.mp0lab',sha256=MP,bytes=len(raw))
    require(bool(a.runtime)==bool(a.runtime_sha256),'runtime manifest pin required')
    if a.runtime:
        source=load(a.runtime/'BOUND.json')
        m=json.loads(source)
        require(sha(source)==a.runtime_sha256 and m['mp0_sha256']==MP and
                m['topology_sha256']==sha(report),'stale runtime manifest')
        for key,name in [('CTY','CTY.lab'),('ZONE.CFG','ZONE.CFG.disabled')]:
            b=load(a.runtime/name)
            require(sha(b)==m['resources'][key],'runtime resource differs from pin')
            blobs[name]=b
            states[key].update(status='DETACHED_PINNED_ONLY',artifact=name,sha256=sha(b),bytes=len(b))
        blobs['BOUND.json']=source
    receipt=(json.dumps(dict(schema='ncdr-single-revision-alpha',release='NO_GO',mountable=False,
                         mp0_sha256=MP,native_accepted=0,resources=states),sort_keys=True,indent=2)+'\n').encode()
    blobs['SINGLE_REVISION.json']=receipt
    def audit(folder):
        require(folder.is_dir() and not folder.is_symlink() and set(blobs)=={x.name for x in folder.iterdir()}
                and all(load(folder/n)==b for n,b in blobs.items()),'staged inventory or bytes mismatch')
    if a.mode=='verify':audit(a.out)
    else:
        require(not a.out.exists(),'stage already exists')
        with tempfile.TemporaryDirectory(prefix='.single-',dir=a.out.parent) as temp:
            stage=Path(temp)/'stage'
            stage.mkdir()
            for name,data in blobs.items():
                with (stage/name).open('xb') as f:f.write(data)
            audit(stage)
            require(not a.out.exists(),'stage already exists')
            os.rename(stage,a.out)
    sys.stdout.buffer.write(receipt)
if __name__=='__main__':
    try:main()
    except (ValueError,OSError,KeyError,TypeError) as e:
        print(f'LAB BLOCKED: {e}',file=sys.stderr)
        sys.exit(2)
