"""Detached city ordinal and boundary envelope; no RD, registration or media claims."""
from pathlib import Path
from decimal import Decimal,ROUND_FLOOR,ROUND_CEILING
from hashlib import sha256
import json,struct,zlib
from src.readers.ncdx_container import decode_bytes

PIN='10125bd52bf074965229170f1cd999a1987aa02410cd3855bc1a43bf9887e2b8'
SUFFIX='.NON_DRIVABLE.ctylab'
def sha(x):return sha256(x).hexdigest()
def need(ok,error):
    if not ok:raise ValueError(error)
def profile(mp,receipt,digest,polygon):
    raw,pr=receipt.read_bytes(),polygon.read_bytes()
    need(sha(raw)==digest and sha(pr)==PIN,'wrong manifest or boundary')
    d=json.loads(raw)
    b=mp.read_bytes()
    need(len(b)==d['candidate_bytes'] and sha(b)==d['candidate_sha256'],'wrong map bytes')
    f,=json.loads(pr,parse_float=Decimal)['features']
    need(f['properties']['relation']==3154746 and f['properties']['version']=='82','wrong city polygon')
    need(f['geometry']['type']=='Polygon','wrong geometry')
    tuples=[p for ring in f['geometry']['coordinates'] for p in ring]
    xx,yy=zip(*tuples)
    corners=[min(xx),min(yy),max(xx),max(yy)]
    need(f['bbox']==corners,'polygon bbox differs from vertices')
    extent=tuple(int((v*100000).to_integral_value(rounding=ROUND_FLOOR if i<2 else ROUND_CEILING))
                 for i,v in enumerate(corners))
    x,y,X,Y=struct.unpack_from('<4i',b,94)
    need(x<=extent[0]<extent[2]<=X and y<=extent[1]<extent[3]<=Y,'city extent not covered by MP0 bounds')
    return d['candidate_sha256'],extent

def encode(extent):
    logical=bytes(48)+b'OMEGA-SYNTHETIC'.ljust(36,b'\0')+struct.pack('<HII',3,1,272)
    logical+=struct.pack('<18x4i144s',*extent,b'KHARKIV')
    stream=zlib.compress(logical,9)
    return struct.pack('<4s5I',b'zip\1',3072,272,0,24,24+len(stream))+stream

def audit_bytes(b,extent):
    idx,raw=decode_bytes(b,max_file_bytes=4096,max_logical_bytes=3072)
    i=lambda lo,hi:int.from_bytes(raw[lo:hi],'little',signed=lo>=112)
    need(idx.block_size_bytes==3072 and idx.block_count==1 and idx.opaque_header_u32_le==0,'wrong CTY container')
    need(len(raw)==272 and raw[:84]==bytes(48)+b'OMEGA-SYNTHETIC'.ljust(36,b'\0')
          and (i(84,86),i(86,90),i(90,94))==(3,1,272),'wrong CTY header')
    need(not any(raw[94:112]) and raw[128:]==b'KHARKIV'.ljust(144,b'\0')
          and tuple(i(p,p+4) for p in (112,116,120,124))==extent,'wrong CTY row')
    return sha(raw)

def run(mp,receipt,digest,polygon,target,mode):
    map_hash,extent=profile(mp,receipt,digest,polygon)
    need(target.name.endswith(SUFFIX) and target.parent.resolve()!=mp.parent.resolve(),'detached CTY required')
    if mode=='build':
        b=encode(extent)
        audit_bytes(b,extent)
        with target.open('xb') as f:f.write(b)
    b=target.read_bytes()
    return dict(map_sha256=map_hash,receipt_sha256=digest,polygon_sha256=PIN,
                city_ordinal=0,city_lab_envelope=extent,physical_sha256=sha(b),
                logical_sha256=audit_bytes(b,extent),physical_bytes=len(b),registered=False,scope='DETACHED_CTY_LAB_ONLY',release='NO_GO')

if __name__=='__main__':
    import sys
    mode,mp,receipt,digest,polygon,target=sys.argv[1:]
    need(mode in ('build','verify'),'use build or verify')
    print(json.dumps(run(Path(mp),Path(receipt),digest,Path(polygon),Path(target),mode),sort_keys=True,indent=2))
