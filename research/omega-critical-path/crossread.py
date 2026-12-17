"""Audit RD/CTY/geometric linkage for the actual built laboratory directory."""
from collections import Counter,defaultdict
import argparse,hashlib,json,struct,sys
from pathlib import Path
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('root',type=Path)
parser.add_argument('build',type=Path)
parser.add_argument('--expect-scope')
parser.add_argument('--expect-source')
args=parser.parse_args()
root,build=args.root,args.build
sys.path[:0]=[str(root/'evidence/omega-phoenix/factory'),str(root/'dependencies/historical')]
from fea_records import records
from src.readers.ncdx_container import decode_bytes

def need(value,reason):
    if not value: raise ValueError(reason)
def sha(b):return hashlib.sha256(b).hexdigest()
def table(b,kind,size):
    k,n,end=struct.unpack_from('<HII',b,84)
    need(k==kind and n>0 and end==len(b)==94+n*size,'address header/count/extent')
    return [b[94+i*size:94+(i+1)*size] for i in range(n)]
def label(b):
    s,z,rest=b.partition(b'\0')
    need(z==b'\0' and s and not any(rest),'unterminated label or nonzero tail')
    return s.decode('ascii')
def load(p):return json.loads(p.read_bytes())

core=build/'Map.ATLAS_LAB_ONLY/core.LAB_ONLY'
res=core/'resources'
report=load(core/'REPORT.json')
receipt=load(build/'NEXUS.json')
cell=load(core/'CELL.json')
mp='Address.NON_DRIVABLE_FIXTURE.mp0lab'
files={p.name:sha(p.read_bytes()) for p in res.iterdir() if p.is_file()}
need(files==report['hashes']==receipt['components']['resources'],'mixed file identity')
need(files[mp]==cell['mp0_sha256']==receipt['replica_audit']['sha256'] and
     report['revision']==cell['revision']==receipt['components']['revision'],'mixed geometry revision')
rd=(res/'RD').read_bytes(); _,cty=decode_bytes((res/'CTY').read_bytes())
cities={}
for row in table(cty,3,178):
    cid=struct.unpack_from('<I',row)[0]; bounds=struct.unpack_from('<4i',row,18)
    need(cid not in cities and bounds[0]<=bounds[2] and bounds[1]<=bounds[3],'city ID or extent')
    cities[cid]=dict(city_id=cid,bounds=list(bounds),name=label(row[34:]))
need(list(cities.values())==[report['road_index']['city']],'city semantic disagreement')
named={}
for i,row in enumerate(table(rd,4,60)):
    cid=struct.unpack_from('<I',row)[0]; xy=struct.unpack_from('<2i',row,8);name=label(row[24:])
    need(cid in cities and name not in named,'unknown city or ambiguous label')
    box=cities[cid]['bounds'];need(box[0]<=xy[0]<=box[2] and box[1]<=xy[1]<=box[3],'anchor outside city')
    named[name]=dict(road_id=i,city_id=cid,name=name,anchor=list(xy))
need(list(named.values())==report['road_index']['roads'],'RD record semantic disagreement')

det=(core/'Named.DETACHED_FEACELL').read_bytes()
need(sha(det)==cell['sha256'],'detached feature identity')
features=Counter()
ends=defaultdict(set)
for a,b,row in records(det,cell['count']):
    n=row.label.decode('ascii')
    need(n in named,'geometry without a road dictionary entry')
    ends[n].update((row.points[0],row.points[-1]))
    features[sha(det[a:b])]+=1
need(set(ends)==set(named),'road without detached geometry')
need(all(tuple(r['anchor']) in ends[n] for n,r in named.items()),'RD anchor not a geometry endpoint')

levels=build/'FourLevels.DETACHED_ONLY'
counts=[]
for k in range(4):
    grid=(levels/f"{100+76*k}.span").read_bytes()
    pointer=(levels/f"{172+76*k}.span").read_bytes()
    need(len(grid)==32 and len(pointer)==4,"sparse descriptor field extent")
    x,y,X,Y,dx,dy,w,h=struct.unpack(">8i",grid)
    at=struct.unpack(">I",pointer)[0]
    directory=(levels/f'{at}.span').read_bytes()
    need(w>0 and h>0 and dx>0 and dy>0 and X>x and Y>y and len(directory)==w*h*10+4,'bad grid or directory extent')
    seen=Counter();occupied=0
    for i in range(w*h):
        start,ln,num,end=struct.unpack_from('>IIHI',directory,i*10)
        need(end>=start and end-start==ln,'cell span disagreement')
        if num==0:
            need(not ln,'empty cell has payload');continue
        occupied+=1
        payload=(levels/f'{start}.span').read_bytes()
        need(len(payload)==ln,'incorrect physical cell length')
        for a,b,row in records(payload,num):
            u,v=row.anchor
            need(x<=u<X and y<=v<Y and (v-y)//dy*w+(u-x)//dx==i,'feature in wrong cell')
            seen[sha(payload[a:b])]+=1
    need(seen==features,'four-level payload drift')
    counts.append(dict(level=k,cells=w*h,occupied=occupied,features=sum(seen.values())))
# Keep semantic validation above independent of declaration and fingerprint checks.
need(receipt.get('schema')=='NEXUS/1' and receipt.get('release')=='NO_GO'
     and receipt.get('native_acceptance') is False,'unexpected lab acceptance declaration')
components=receipt['components']
scope=sha((json.dumps(components,ensure_ascii=False,sort_keys=True,separators=(',',':'))+'\n').encode())
need(scope==receipt.get('scope'),'receipt scope mismatch')
need(args.expect_scope is None or scope==args.expect_scope,'unexpected pinned scope')
need(args.expect_source is None or components['source']==args.expect_source,'unexpected pinned source')
detached={}
for dirname in ('Map.ATLAS_LAB_ONLY/junction.DETACHED_ONLY','Grid.DETACHED_ONLY','FourLevels.DETACHED_ONLY'):
    folder=build/dirname
    need(folder.is_dir() and not folder.is_symlink(),'invalid detached directory')
    for path in folder.rglob('*'):
        need(not path.is_symlink() and (path.is_dir() or path.is_file()),'unexpected detached entry')
        if path.is_file():
            detached[path.relative_to(build).as_posix()]=sha(path.read_bytes())
need(detached==components['detached'],'detached file mismatch')
print(json.dumps(dict(scope=receipt['scope'],mp0=files[mp],roads=len(named),cities=len(cities),features=sum(features.values()),levels=counts,
  assurance='RD_CTY_AND_DETACHED_FEA_LINKAGE_NOT_NATIVE_REGISTRATION',release='NO_GO'),indent=2,sort_keys=True))
