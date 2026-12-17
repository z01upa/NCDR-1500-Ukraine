"""Execute exact-key corridor controls (full or local, both directions)."""
import json
from pathlib import Path
import subprocess
import sys
work,nav,core,variant,direction,profile=sys.argv[1:]
work=Path(work)
p=work/(variant+'.NON_DRIVABLE_FIXTURE.mp0lab')
if profile not in ('local','full'): raise ValueError('select local or full')
wrapper=Path('evidence/omega-odyssey/transport/oem.py').read_text()
if profile=='local':
    needle="a,b=case['nodes'][0],case['nodes'][-1]"
    if wrapper.count(needle)!=1: raise ValueError('different reviewed runner')
    wrapper=wrapper.replace(needle,"a,b=45100,45089")
raw=subprocess.check_output([sys.executable,'-B','-c',wrapper,'evidence',nav,core,str(p),'0',direction])
result=json.loads(raw)
rows=(result.get('route_output') or {}).get('rows',[])
print(json.dumps(dict(variant=variant,profile=profile,direction=direction,status=result['return_value'],boundary=result['next_boundary'],sha256=result['source_file_sha256'],routes=len(rows),target=[(a['key'],b['key'],b['operand']) for a,b in zip(rows,rows[1:]) if {a['key'],b['key']}=={45096,45095}]),sort_keys=True))
