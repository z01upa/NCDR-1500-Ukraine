"""Single-command structural build with mandatory independent readback before publication."""
import argparse
import hashlib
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
    p.add_argument('--overrides',type=Path,help='explicit reviewed source name to native search key mapping; bound by NEXUS')
    p.add_argument('--bbox',nargs=4,required=True)
    p.add_argument('--budget',type=int,default=2500)
    p.add_argument('--address-preflight',action='store_true',help='gate on exact bbox-retained name keys before compiling')
    p.add_argument('--overrides-sha256',help='independent hash for reviewed spelling overrides in address preflight')
    p.add_argument('--expect-scope')
    p.add_argument('--expect-mp0')
    p.add_argument('--source-transport',action='store_true',help='bind strict and diagnostic source plans before publication; no native encoding')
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
    require(a.address_preflight or not a.overrides_sha256,'override pin is only supported with address preflight')
    if a.address_preflight:
        gate=[sys.executable,'-B',str(ev/'omega-metropolis/address/pre_city.py'),str(root),
              '--source',str(a.source),'--source-sha256',a.source_sha256,
              '--profile',a.profile,'--bbox',*a.bbox]
        if a.overrides:
            require(a.overrides_sha256,'reviewed preflight overrides require an explicit hash')
            gate+=['--overrides',str(a.overrides),'--overrides-sha256',a.overrides_sha256]
        else:
            require(not a.overrides_sha256,'override pin has no file')
        check=subprocess.run(gate,capture_output=True)
        if check.returncode:
            sys.stderr.buffer.write(check.stdout+check.stderr)
            return check.returncode
    sys.path.insert(0,str(ev/'omega-convergence-final/factory'))
    from transaction import publish
    with tempfile.TemporaryDirectory(prefix='.breakthrough-',dir=out.parent) as td:
        stage=Path(td)/'candidate.MAP_LAB_ONLY' if a.mode=='build' else out
        cmd=['--source',str(a.source),'--source-sha256',a.source_sha256,'--city',a.city,
             '--profile',a.profile,'--bbox',*a.bbox,'--budget',str(a.budget)]
        if a.overrides:
            cmd+=['--overrides',str(a.overrides)]
        if a.expect_scope:
            cmd+=['--expect-scope',a.expect_scope]
        c=run(ev/'omega-nexus/factory/nexus.py',root,a.mode,stage,*cmd)
        require(not a.expect_mp0 or c['mp0']==a.expect_mp0,'MP0 pin mismatch')
        r=run(ev/'omega-critical-path/crossread/crossread.py',root,stage,
              '--expect-scope',c['scope'],'--expect-source',a.source_sha256)
        s=run(here/'transport/obligations.py',a.source,stage)
        identity=lambda x:(x['scope'],x['mp0'],x['release'])
        require(identity(c)==identity(r)==identity(s) and c['release']=='NO_GO','candidate identity mismatch')
        result=dict(release='NO_GO',compile=c,crossread=r,transport_obligations=s)
        if a.source_transport:
            sys.path.insert(0,str(ev/'omega-integration-lock/transport'))
            sys.path.insert(0,str(here/'transport'))
            from source_graph import compile_graph
            modes={}
            for key,flag in (('strict',False),('experimental_direction_only',True)):
                q=compile_graph(a.source,stage,experimental=flag)
                require(identity(q['pin'])==identity(c) and q['admission']=='NO_GO','transport plan identity mismatch')
                content=json.dumps(q,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
                modes[key]=dict(arc_count=len(q['arcs']),forbidden=len(q['forbidden']),quarantined=q['quarantined_arcs'],
                                excluded=q['excluded'],sha256=hashlib.sha256(content).hexdigest())
            result['source_transport']=dict(native_encoding=False,**modes)
        if a.mode=='build':
            publish(stage,out)
        print(json.dumps(result,ensure_ascii=False,sort_keys=True))
if __name__=='__main__':
    raise SystemExit(main())
