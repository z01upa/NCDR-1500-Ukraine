"""Single-command structural build with mandatory independent readback before publication."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

def run(script, *args):
    return json.loads(subprocess.check_output([sys.executable,'-B',str(script),*map(str,args)]))

def require(ok,why):
    if not ok:
        raise ValueError(why)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('root',type=Path)
    p.add_argument('mode',choices=['build','verify'])
    p.add_argument('out',type=Path)
    p.add_argument('--source',type=Path,required=True)
    p.add_argument('--source-sha256',required=True)
    p.add_argument('--city',required=True)
    p.add_argument('--profile',choices=['uk','ascii'],required=True)
    p.add_argument('--bbox',nargs=4,required=True)
    p.add_argument('--budget',type=int,default=2500)
    p.add_argument('--expect-scope')
    p.add_argument('--expect-mp0')
    a=p.parse_args()
    out=a.out.absolute()
    require(out.name.endswith('.MAP_LAB_ONLY') and not out.is_symlink(),'unsafe target')
    if a.mode=='verify':
        require(a.expect_scope and a.expect_mp0 and out.is_dir(),'verification requires both external pins')
    else:
        require(not os.path.lexists(out),'target exists')
    root=a.root.resolve()
    ev=root/'evidence'
    here=Path(__file__).resolve().parent
    sys.path.insert(0,str(ev/'omega-convergence-final/factory'))
    from transaction import publish
    with tempfile.TemporaryDirectory(prefix='.breakthrough-',dir=out.parent) as td:
        stage=Path(td)/'candidate.MAP_LAB_ONLY' if a.mode=='build' else out
        cmd=['--source',str(a.source),'--source-sha256',a.source_sha256,'--city',a.city,
             '--profile',a.profile,'--bbox',*a.bbox,'--budget',str(a.budget)]
        if a.expect_scope:
            cmd+=['--expect-scope',a.expect_scope]
        c=run(ev/'omega-nexus/factory/nexus.py',root,a.mode,stage,*cmd)
        require(not a.expect_mp0 or c['mp0']==a.expect_mp0,'MP0 pin mismatch')
        r=run(ev/'omega-critical-path/crossread/crossread.py',root,stage,
              '--expect-scope',c['scope'],'--expect-source',a.source_sha256)
        s=run(here/'transport/obligations.py',a.source,stage)
        identity=lambda x:(x['scope'],x['mp0'],x['release'])
        require(identity(c)==identity(r)==identity(s) and c['release']=='NO_GO','candidate identity mismatch')
        if a.mode=='build':
            publish(stage,out)
        print(json.dumps(dict(release='NO_GO',compile=c,crossread=r,transport_obligations=s),
                         ensure_ascii=False,sort_keys=True))
if __name__=='__main__':
    main()
