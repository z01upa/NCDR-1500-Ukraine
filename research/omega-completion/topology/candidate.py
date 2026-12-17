"""Detached positive-length local extension to MP0, never a drivable product.
Arguments: pinned OSM, city_key_plan.py, private ledger, then planner arguments.
Run with repository and Phoenix transport on PYTHONPATH in an empty work dir.
"""
import contextlib,io,hashlib,json,runpy,sys,zlib,struct,csv
from collections import Counter,defaultdict
from pathlib import Path
from decimal import Decimal
from xml.etree.ElementTree import iterparse
from tools.ncdr231_link.NATIVE_INTERPARCEL_LINKER import _coincident_local_s0
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from ncdr_mac.native_container import parts,inflate
from vincenty import metres
from ncdr234_length_encoder import encode_mm
if not __debug__:raise RuntimeError('checks mandatory')
source,planner,ledger,*args=sys.argv[1:]
sys.argv=[planner,*args]
with contextlib.redirect_stdout(io.StringIO()):G=runpy.run_path(planner)
gs=G['gs']
sha=lambda x:hashlib.sha256(x).hexdigest()
baseline=Path(args[-1]).read_bytes()
pin=Path(source).read_bytes()
assert sha(pin)=='b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52'
B=json.loads(Path(ledger).read_bytes())['physical_binding']
rows=B['private_occurrence_rows']
assert B['binding_sha256']==sha(json.dumps([sha(baseline),sha(pin),rows],separators=(',',':')).encode())=='b8df5216ca216c914b380bab3fd226435374c69318550a3e950459cfd0d398f8'
own={}
for w,i,_,u,v,a,b,*rest in rows:
    for n,k in [(u,tuple(a)),(v,tuple(b))]:assert own.setdefault(n,k)==k
assert len(own)==len(set(own.values()))==101299
assert all(own[n]==k for n,k in G['anchor'].items())
pts={}; ways={k[0] for k in G['add']}; checked=set()
for _,x in iterparse(io.BytesIO(pin)):
    if x.tag=='node' and (n:=int(x.attrib['id'])) in G['xy']:
        pts[n]=tuple(Decimal(x.attrib[q]) for q in ('lon','lat'))
        assert tuple(round(t*100000) for t in pts[n])==G['xy'][n]
    if x.tag=='way' and (w:=int(x.attrib['id'])) in ways:
        nd=[int(q.attrib['ref']) for q in x.findall('nd')]
        for i,uv in enumerate(zip(nd,nd[1:])):
            if (w,i) in G['add']:
                assert uv==G['add'][w,i];checked.add((w,i))
    if x.tag in ('node','way','relation'):x.clear()
assert checked==set(G['add'])
bygroup=defaultdict(list)
for j,group in enumerate(G['groups']):
    for k,(u,v) in sorted(G['add'].items()):
        if u not in group:continue
        mm=round(1000*metres(pts[u],pts[v]))
        try:word=encode_mm(mm)
        except ValueError:word=0
        bygroup[j].append((k,u,v,mm,word))
extra=defaultdict(list)
for group in bygroup.values():
    if all(x[-1]>0 for x in group):extra[G['owner'][group[0][1]]].extend(group)
print('eligible',sum(map(len,extra.values())),len(extra),flush=True)
new=dict(own); inv={k:n for n,k in own.items()}
h,cat,trailer,zs=parts(baseline)
table=bytearray(); streams=bytearray(); additions=[]
def build(p,items):
    g=gs[p]
    assert all(not g['sections'][i] and not g['index'][i][1] for i in (1,3,6,7,8,9,10))
    ids={n for _,u,v,_,_ in items for n in (u,v)}-own.keys()
    order=sorted([(pt,0,j,inv[p,j]) for j,pt in enumerate(g['coordinates'])]+[(G['xy'][n],1,n,n) for n in ids])
    xy=[t[0] for t in order]
    assert len(order)<=4096 and len(g['edges'])+len(items)<=4096
    for j,(_,_,_,n) in enumerate(order):new[n]=(p,j)
    old=[[(f,k if f else new[inv[p,k]][1]) for f,k in e['ends']] for e in g['edges']]
    # Existing guard still validates all prior edges and all foreign references.
    s0=_coincident_local_s0(xy,g['secondary'],old)
    s5=bytearray(g['sections'][5]); inc=defaultdict(list)
    for j,(a,b) in enumerate(old):struct.pack_into('<HH',s5,14*j+6,a[1],b[1])
    for j,((w,i),u,v,mm,word) in enumerate(items,len(old)):
        assert new[u][0]==new[v][0]==p and new[u]!=new[v] and pts[u]!=pts[v]
        assert 0<word==(mm*3937+600000)//1200000
        a,b=new[u][1],new[v][1]
        inc[a].append((j,0));inc[b].append((j,1))
        s5.extend(struct.pack('<HHBBHHI',0,0,255,255,a,b,word))
        additions.append([w,i,None,u,v,new[u],new[v],mm,word,[(p,j,True,[u,v])]])
    s4=bytearray()
    for j,(_,fresh,k,n) in enumerate(order):
        rec=bytearray(10) if fresh else bytearray(g['sections'][4][10*k:10*k+10])
        for eid,side in inc[j]:
            d=rec[0]&15
            assert d<4 and not any(rec[2+2*d:]) and not rec[1] and not (rec[0]>>(4+d))
            rec[0]=(rec[0]+1)|(side<<(4+d))
            struct.pack_into('<H',rec,2+2*d,eid)
        s4+=rec
    body=bytearray(); directory=bytearray()
    for section,count in zip([s0,b'',g['sections'][2],b'',s4,s5]+[b'']*5,
        [len(order),0,len(g['secondary']),0,len(order),len(s5)//14]+[0]*5,strict=True):
        directory+=struct.pack('<HH',46+len(body),count);body+=section
    return bytes(directory)+bytes(2)+body
for p,(r,z) in enumerate(zip(cat,zs,strict=True)):
    size=r[5]
    if p in extra:
        raw=build(p,sorted(extra[p]));size=len(raw);z=zlib.compress(raw,9)
    table+=struct.pack('<4iIHH',*r[:4],114+28*len(cat)+len(streams),size,len(z))
    streams+=z
data=h+table+trailer+streams
vh,vc,vt,vz=parts(data)
assert (vh,vt)==(h,trailer) and len(vc)==len(cat)
out=[read(inflate(z,r[5])) for z,r in zip(vz,vc,strict=True)]
xyindex=defaultdict(list)
for p,g in enumerate(out):
    assert vc[p][:4]==cat[p][:4] and g['secondary']==gs[p]['secondary']
    for j in g['nodes']:xyindex[g['coordinates'][j]].append((p,j))
    for j,e in enumerate(gs[p]['edges']):
        assert all(g['edges'][j][k]==e[k] for k in ('opaque','flags','length_word'))
assert len(set(new.values()))==len(new)==sum(len(g['nodes']) for g in out)
for n,(p,j) in new.items():
    if n in own:
        a,b=own[n];expected=gs[a]['coordinates'][b]
        refs=gs[a]['nodes'][b]['refs']
        assert out[p]['nodes'][j]['refs'][:len(refs)]==refs
    else:expected=G['xy'][n]
    assert out[p]['coordinates'][j]==expected
seen=set(); shifted=0; links=0
for w,i,_,u,v,a,b,mm,word,reps in rows+additions:
    assert len(reps)==len({new[u][0],new[v][0]})
    assert {p for p,*_ in reps}=={new[u][0],new[v][0]}
    links+=int(len(reps)==2)
    for p,j,forward,_ in reps:
        assert (p,j) not in seen
        seen.add((p,j));g=out[p];e=g['edges'][j]
        assert e['length_word']==word
        for side,((f,s),n) in enumerate(zip(e['ends'],(u,v) if forward else (v,u),strict=True)):
            if f:
                assert xyindex[g['secondary'][s]]==[new[n]] and new[n][0]!=p
                shifted+=int(own[n]!=new[n])
            else:
                assert (p,s)==new[n]
                node=g['nodes'][s];slot=node['refs'].index(j)
                assert (node['prefix'][0]>>(4+slot))&1==side
assert len(seen)==sum(len(g['edges']) for g in out)
def stats(rr):
    parents={};deg=Counter()
    def find(x):
        while x!=parents.setdefault(x,x):
            parents[x]=parents[parents[x]];x=parents[x]
        return x
    for _,_,_,u,v,*tail in rr:
        parents[find(u)]=find(v);deg.update([u,v])
    full=Counter(n for _,_,_,u,v,*rest in rows for n in (u,v))
    for x in csv.DictReader(Path(args[0]).read_text(encoding='utf-8-sig').splitlines()):
        full.update([int(x['node_a']),int(x['node_b'])])
    return dict(edges=len(rr),nodes=len(deg),components=len(set(map(find,deg))),
        artificial_dead_ends=sum(d==1 and full[n]>1 for n,d in deg.items()),
        deficient_heads=sum(d<full[n] for n,d in deg.items()))
result=dict(scope='isolated positive-length structural MP0, no native transport, no address binding',release='NO_GO',baseline=sha(baseline),candidate=sha(data),bytes=len(data),before=stats(rows),after=stats(rows+additions),canonical_added=0,isolated_added=len(additions),changed_parcels=len(extra),reindexed_heads=sum(new[n]!=k for n,k in own.items()),external_witnesses_shifted=shifted,reciprocal_links=links,checked_physical_edges=len(seen),mm_min=min(r[7] for r in additions),mm_max=max(r[7] for r in additions))
print(json.dumps(result,indent=2))
Path('candidate.NON_DRIVABLE.mp0lab').write_bytes(data)
Path('RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
