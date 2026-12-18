"""Bind exact OSM source incidence, independently of MP0 physical keys."""
from collections import defaultdict
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
from xml.etree import ElementTree as ET
import argparse,json

SCHEMA='mp0-osm-occurrence-binding-v1'
OLD='baf288f76fb7bdcd5da2cd74ac018c1786261e8414c75b3e00301d7a04e2e688'
NEW='87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0'
OLD_SOURCE='b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52'
NEW_SOURCE='a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741'
ALT_SOURCE='98a4281cff8fd9785910b580792c10fb77d3a5eb4cf50a6b46815d2450bd61d3'

def canon(v): return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def sha(v): return sha256(v).hexdigest()
def need(ok,msg):
    if not ok: raise ValueError(msg)

def scope(source,mp0,receipt,source_pin,graph_pin):
    from mp0_crosswalk import bind
    source,mp0,receipt=(Path(p).read_bytes() for p in (source,mp0,receipt))
    need(sha(source)==source_pin and sha(mp0)==graph_pin,'source/graph pin mismatch')
    summary,rows=bind(source,mp0,json.loads(receipt))
    x=summary['records_sha256']
    need(summary['source_sha256']==source_pin and summary['mp0_sha256']==graph_pin and x==sha(canon(rows)),'crosswalk drift')
    return make_binding(source,rows,graph_pin,x,sha(receipt))

def make_binding(source,rows,graph_pin,source_crosswalk_pin,receipt_pin):
    required={r[0] for r in rows}
    nodes,ways={},{}
    root=ET.fromstring(source)
    need(root.tag=='osm','expected frozen OSM XML')
    for obj in root:
        if obj.tag=='node':
            oid=int(obj.get('id'))
            need(oid not in nodes,'duplicate OSM node')
            xy=tuple(Decimal(obj.get(k))*10**7 for k in ('lon','lat'))
            need(all(d==int(d) for d in xy),'unexpected source coordinate precision')
            nodes[oid]=tuple(map(int,xy))
        elif obj.tag=='way' and int(obj.get('id')) in required:
            oid=int(obj.get('id')); ver=int(obj.attrib['version'])
            refs=tuple(int(n.get('ref')) for n in obj.findall('nd'))
            tags=tuple(sorted((t.get('k'),t.get('v')) for t in obj.findall('tag')))
            need(oid not in ways and ver>0 and len(refs)>=2 and len({k for k,_ in tags})==len(tags),'invalid way version/source')
            ways[oid]=(ver,refs,tags)
    need(ways.keys()==required,'missing OSM way')
    fingerprints={w:(sha(canon([[n,*nodes[n]] for n in refs])),sha(canon(tags)))
                  for w,(_,refs,tags) in ways.items()}
    records,physical,by_pair={},{},defaultdict(list)
    for w,o,a,b,same,ha,hb,copies in rows:
        version,refs,_=ways[w]
        need(tuple(refs[o:o+2])==(a,b) and type(same) is bool and same==(a<b),'incorrect source orientation')
        need(len(ha)==len(hb)==2 and ha!=hb and copies,'invalid head/copy shape')
        ordered=(a,b) if same else (b,a)
        identity=[w,version,o,a,b,*fingerprints[w]]; ident=sha(canon(identity))
        need(ident not in records,'duplicate occurrence')
        owned={ha[0],hb[0]}
        need(len(copies)==len(owned) and {c[0] for c in copies}==owned,'incorrect owner pairs')
        links=[]
        for p,e,x,y in copies:
            need(0<=p<=0xfffff and 0<=e<4096,'invalid L0 wire index')
            key=(p<<12)|e
            need(key not in physical,'duplicate physical index')
            local=[]
            for n,h,wire in zip(ordered,(ha,hb),(x,y),strict=True):
                need(type(wire[0]) is bool and wire[0]==(h[0]!=p),'wrong endpoint domain')
                if not wire[0]:
                    need(wire[1]==h[1],'wrong local head index'); local.append(n)
            links.append([key,local]); physical[key]=ident
        records[ident]=[identity,sorted(links)]
        pair=tuple(sorted(tuple(round(Decimal(x)/100) for x in nodes[n]) for n in (a,b)))
        by_pair[pair].extend(key for key,_ in links)
    return dict(schema=SCHEMA,source_sha256=sha(source),mp0_sha256=graph_pin,receipt_sha256=receipt_pin,
                source_crosswalk_sha256=source_crosswalk_pin,records=records,release='NO_GO',native_accepted=False),physical,by_pair

def require_binding(binding,graph_sha,binding_sha):
    need(binding.get('schema')==SCHEMA and binding.get('mp0_sha256')==graph_sha and
         sha(canon(binding))==binding_sha and binding.get('release')=='NO_GO' and
         binding.get('native_accepted') is False,'mixed revision or modified binding')

def compare(old,new):
    ob,ok,op=old; nb,nk,np=new
    a,b=ob['records'],nb['records']; common=a.keys() & b.keys()
    need(all(a[k][0]==b[k][0] for k in common),'identity digest collision')
    ambiguous=[(key,ok[key],set(np.get(pair,()))) for pair,keys in op.items()
               if len(np.get(pair,()))>1 for key in keys]
    unique=withheld=wrong_occurrence=missing=0
    for key,ident,candidates in ambiguous:
        if ident not in common:
            missing+=1; continue
        local=next(local for k,local in a[ident][1] if k==key)
        exact={k for k,_ in b[ident][1]}
        need(exact<=candidates,'OSM binding and diagnostic candidate disagreement')
        wrong_occurrence+=bool(candidates-exact)
        copies=[k for k,n in b[ident][1] if set(local)<=set(n)]
        unique+=len(copies)==1; withheld+=len(copies)!=1
    def brief(bd,keys):
        return {**{k:v for k,v in bd.items() if k!='records'},'identity_count':len(bd['records']),
                'physical_s5':len(keys),'binding_sha256':sha(canon(bd))}
    def kos(k):
        ident=ok[k]
        return dict(old=hex(k),same_occurrence=ident in common,new_wire_copies=[hex(x) for x,_ in b[ident][1]] if ident in common else [],identity_sha256=ident)
    return dict(old=brief(ob,ok),new=brief(nb,nk),shared_identities=len(common),old_only=len(a)-len(common),
                new_only=len(b)-len(common),old_ambiguous_physical_rows=len(ambiguous),
                ambiguous_with_identity_missing=missing,ambiguous_unique_copy_by_local_source_heads=unique,
                ambiguous_no_unique_copy_after_identity=withheld,ambiguous_endpoint_false_other_occurrence=wrong_occurrence,
                kosmichna=kos(0x00028012),native_accepted=False,address_inference=False,release='NO_GO')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('old_source','old_mp0','old_receipt','new_source','new_mp0','new_receipt'):
        p.add_argument(name,type=Path)
    p.add_argument('--private-new-binding',type=Path)
    p.add_argument('--alternate-reviewed-source', action='store_true',
                   help='explicit 765-way alternate extract only after exact H6 MP0 recreation')
    args=p.parse_args()
    old=scope(args.old_source,args.old_mp0,args.old_receipt,OLD_SOURCE,OLD)
    new=scope(args.new_source,args.new_mp0,args.new_receipt,ALT_SOURCE if args.alternate_reviewed_source else NEW_SOURCE,NEW)
    result=compare(old,new)
    result['source_profile']='reviewed-765-way-alternate' if args.alternate_reviewed_source else 'pinned-769-way-national'
    pin=result['new']['binding_sha256']
    require_binding(new[0],NEW,pin)
    try: require_binding(new[0],OLD,pin)
    except ValueError: result['mixed_revision_rejected']=True
    else: raise ValueError('accepted mixed revision')
    if args.private_new_binding is not None:
        with args.private_new_binding.open('xb') as f: f.write(canon(new[0])+b'\n')
    print(json.dumps(result,indent=2,sort_keys=True))

if __name__=='__main__': main()
