from pathlib import Path
import sys, tempfile,json,shutil
from matrix import assemble,classify
from compare import candidate

head,stage,base,manifest=sys.argv[1:]
stage,base,manifest=map(Path,(stage,base,manifest))
def reject(fn):
    try:fn()
    except (ValueError,OSError):return
    raise AssertionError('negative control accepted')
good=assemble(head,stage,base,manifest)
assert good==assemble(head,stage,base,manifest)
assert len(good['resources'])==12 and all(len(r['gates'])==8 for r in good['resources'].values())
assert good['native_city_resources_accepted']==0 and good['release']=='NO_GO'
m,a,n=classify({'/INSTALL/TEST.CTY':{'size':100},'/DB/ZONE.CFG':{'size':78},'/DB/A.ABC':{'size':94}})
assert m['ZONE.CFG'] and not m['CTY'] and a=={'ABC':1} and n==1
with tempfile.TemporaryDirectory(prefix='qa-',dir=Path('.')) as workspace:
    tmp=Path(workspace)
    bad=tmp/'candidate'
    shutil.copytree(stage,bad)
    r=json.loads((bad/'SINGLE_REVISION.json').read_bytes())
    r['resources']['MP0']['native_accepted']=True
    (bad/'SINGLE_REVISION.json').write_text(json.dumps(r))
    reject(lambda:candidate(bad))
    original=json.loads(manifest.read_bytes())
    duplicate=tmp/'dup.json'
    duplicate.write_text(json.dumps([original[0],original[0]]))
    reject(lambda:assemble(head,stage,base,duplicate))
    mismatch=tmp/'mismatch.json'
    original[0]['sha256']='0'*64
    mismatch.write_text(json.dumps(original))
    reject(lambda:assemble(head,stage,base,mismatch))
print('PASS: repeat deterministic; 12 × 8 gates; installer false positive excluded; forged candidate promotion, duplicate ID, and wrong ISO SHA rejected.')
