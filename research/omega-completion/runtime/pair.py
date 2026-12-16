"""Detached RD/CTY laboratory projection; no S8 or stock search claim."""
import json,sys
from pathlib import Path
from hashlib import sha256
import rd_cty_compiler as roads
from cty_city_lab import profile,sha,need,audit_bytes
from ncdr_mac.native_container import parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read

BASE='06662bc79627bccfbe8d4d844ea69f7d461d014b2dbff00d443fa1b415c97cc1'
SRC='b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52'
RECEIPT='782a76306b69be6e7553af6a4fe1e317e318b391be2fef2776eb5b35e34cd707'
LEDGER='b8df5216ca216c914b380bab3fd226435374c69318550a3e950459cfd0d398f8'
PIN='94cc87e846c841f42f61166c36e45c3ef1aba7deadf3a5d94070b010d26badd8'

def context(base):
    folder=base/'confluence/Boundary.CONFLUENCE_LAB_ONLY'
    mp=folder/'Region.confluence.NON_DRIVABLE_FIXTURE.mp0lab'
    digest,extent=profile(mp,folder/'CONFLUENCE_LAB_REVISION.json',RECEIPT,base/'source/boundary.geojson')
    raw=mp.read_bytes()
    need(sha(raw)==digest==BASE,'MP0 revision')
    ledger=json.loads((base/'unification/wake-1800/ledger.private.json').read_bytes())['physical_binding']['private_occurrence_rows']
    need(sha(json.dumps([BASE,SRC,ledger],separators=(',',':')).encode())==LEDGER,'ledger revision')
    _,rows,_,streams=parts(raw)
    gs=[read(inflate(s,row[5])) for row,s in zip(rows,streams,strict=True)]
    lookup={(r[0],r[1]):r for r in ledger}
    need(len(lookup)==len(ledger),'duplicate way ordinal')
    return extent,lookup,gs

def bind(ctx,labels,provenance):
    extent,lookup,gs=ctx
    need(len(labels)==len(set(labels)) and set(labels)==set(provenance) and 0<len(labels)<65536,'label mismatch')
    rr=[];seen=set();physical=set()
    for i,label in enumerate(labels):
        (original,refs),=provenance[label].items()
        coords=[]
        for w,j,version in refs:
            need(version>0 and (w,j) not in seen,'duplicate or versionless segment')
            seen.add((w,j))
            _,_,name,u,v,a,b,mm,word,reps=lookup[w,j]
            need(name==original and u!=v and len(reps)==len({a[0],b[0]}),'source mismatch')
            ends=[tuple(gs[h]['coordinates'][k]) for h,k in (a,b)]
            need({p for p,*_ in reps}=={a[0],b[0]},'owner mismatch')
            for p,eid,fwd,local in reps:
                need((p,eid) not in physical,'duplicate physical edge')
                physical.add((p,eid));g=gs[p]
                for (foreign,slot),n in zip(g['edges'][eid]['ends'],(0,1) if fwd else (1,0),strict=True):
                    owner,k=(a,b)[n]
                    need(bool(foreign)==(p!=owner) and (foreign or k==slot),'physical key mismatch')
                    need(tuple(g['secondary' if foreign else 'coordinates'][slot])==ends[n],'endpoint mismatch')
            coords.extend(xy for xy in ends if extent[0]<=xy[0]<=extent[2] and extent[1]<=xy[1]<=extent[3])
        need(coords,'no endpoint in city envelope')
        rr.append(dict(road_id=i,city_id=0,name=label,anchor=list(min(coords))))
    return dict(city=dict(city_id=0,name='KHARKIV',bounds=list(extent)),roads=rr),len(seen),len(physical)

def audit(rd,cty,desc):
    audit_bytes(cty,tuple(desc['city']['bounds']))
    n=len(desc['roads'])
    need(len(rd)==94+60*n and rd[:84]==bytes(48)+b'OMEGA-SYNTHETIC'.ljust(36,b'\0'),'RD header')
    need([int.from_bytes(rd[i:j],'little') for i,j in ((84,86),(86,90),(90,94))]==[4,n,len(rd)],'RD bounds')
    for i,r in enumerate(desc['roads']):
        q=rd[94+60*i:154+60*i]
        need(not any(q[:8]+q[16:24]) and i==r['road_id'] and r['city_id']==0,'ordinal or reserved')
        need([int.from_bytes(q[k:k+4],'little',signed=True) for k in (8,12)]==r['anchor'],'RD anchor')
        need(q[24:]==r['name'].encode('ascii').ljust(36,b'\0') and q[-1]==0,'RD text')

def run(base,partial,target,mode='verify'):
    base,partial,target=map(Path,(base,partial,target))
    raw=partial.read_bytes()
    need(sha(raw)==PIN and mode in ('build','verify'),'unreviewed partial or mode')
    s=json.loads(raw);city,=s['spec']['cities']
    need(city['id']==0 and city['label']=='KHARKIV' and s['exact_parent_mp0_sha256']==BASE,'identity')
    for k,h in s['resources'].items():
        need(sha((partial.parent/(k+'.zip1.synthetic')).read_bytes())==h,'parent hash')
    labels=[r['label'] for r in city['roads']]
    need([r['id'] for r in city['roads']]==list(range(len(labels))),'road order')
    desc,n,m=bind(context(base),labels,s['provenance'])
    if mode=='build':
        data=roads.encode(desc);audit(data['EU.RD'],data['EUZ.CTY'],desc)
        target.mkdir()
        for k,v in data.items():(target/(k.split('.')[1]+'.lab')).write_bytes(v)
    rd,cty=[(target/(k+'.lab')).read_bytes() for k in ('RD','CTY')]
    audit(rd,cty,desc)
    result=dict(mp0_sha256=BASE,partial_sha256=PIN,resources=dict(RD=sha(rd),CTY=sha(cty)),parent_resources=s['resources'],release='NO_GO',ledger_sha256=LEDGER,physical_edges=m,segments=n,labels=len(labels),native=False,activation=False,s8=False,scope='LAB_ONLY endpoint minima, zero unknown fields; no IOF/IL or stock search')
    receipt=target/'PAIR.json'
    if mode=='build':receipt.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    need(json.loads(receipt.read_bytes())==result,'receipt mismatch')
    return result
if __name__=='__main__':print(json.dumps(run(*sys.argv[1:])))
