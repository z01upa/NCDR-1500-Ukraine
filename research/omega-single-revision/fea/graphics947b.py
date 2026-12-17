"""Strictly detached E7 geometry view for the rebuilt city MP0. No stock FEA/CID claims."""
import contextlib,hashlib,io,json,os,runpy,struct,sys,tempfile
from pathlib import Path
from xml.etree.ElementTree import iterparse
from decimal import Decimal
if not __debug__:raise RuntimeError('checks mandatory')
candidate,rebuild,source,planner,ledger,table,plan,geo,receipt,baseline,out=map(lambda p:Path(p).resolve(),sys.argv[1:])
def sha(raw):return hashlib.sha256(raw).hexdigest()
def check(condition):
    if not condition:raise ValueError('detached view validation failed')
want='947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2'
check(sha(candidate.read_bytes())==want)
with tempfile.TemporaryDirectory() as td:
    cwd=os.getcwd()
    os.chdir(td)
    try:
        sys.argv=list(map(str,(rebuild,source,planner,ledger,table,plan,geo,receipt,baseline)))
        with contextlib.redirect_stdout(io.StringIO()):
            s=runpy.run_path(str(rebuild))
        check(Path('candidate.NON_DRIVABLE.mp0lab').read_bytes()==candidate.read_bytes())
    finally:
        os.chdir(cwd)
orig,delta=s['rows'],s['additions']
rows=sorted((w,i,u,v) for w,i,_,u,v,*_ in orig+delta)
check(len(rows)==109611 and len(delta)==167)
need={n for _,_,u,v in rows for n in (u,v)}
coords={}
for _,e in iterparse(source):
    if e.tag=='node':
        n=int(e.attrib['id'])
        if n in need:
            ds=[Decimal(e.attrib[k])*10**7 for k in ('lon','lat')]
            check(all(d==int(d) for d in ds))
            coords[n]=tuple(map(int,ds))
    if e.tag in ('node','way','relation'):e.clear()
check(set(coords)==need)
hdr=b'LABGEOE7\0'+bytes.fromhex(want)
fmt=struct.Struct('<QIQQ4i')
raw=hdr+b''.join(fmt.pack(w,i,u,v,*coords[u],*coords[v]) for w,i,u,v in rows)
def audit(raw):
    check(raw.startswith(hdr))
    seen={}
    for r in fmt.iter_unpack(raw[len(hdr):]):
        w,i,u,v,x,y,q,z=r
        check((w,i) not in seen and (x,y)==coords[u] and (q,z)==coords[v] and (x,y)!=(q,z))
        seen[w,i]=(u,v)
    check(seen=={(w,i):(u,v) for w,i,u,v in rows})
    return len(seen)
with out.open('xb') as f:f.write(raw)
count=audit(out.read_bytes())
neg=0
for invalid in (hdr[:9]+bytes.fromhex(s['result']['baseline'])+raw[len(hdr):],raw[:-fmt.size],raw+raw[-fmt.size:],raw[:-1]+bytes([raw[-1]^1])):
    try:audit(invalid)
    except ValueError:neg+=1
check(neg==4)
coinc=sum(s['G']['xy'][u]==s['G']['xy'][v] for _,_,_,u,v,*_ in delta)
print(json.dumps(dict(scope='DETACHED_EXACT_E7_VIEW_NO_STOCK_FEA_PDX_OR_CID',release='NO_GO',
    city_mp0=want,source_sha256=sha(source.read_bytes()),geometry_sha256=sha(raw),count=count,
    added=len(delta),additional_coincident_at_mp0_resolution=coinc,negative_rejections=neg,
    prior_mp0_rejected=True,stock_fea=False,cid=False),indent=2))
