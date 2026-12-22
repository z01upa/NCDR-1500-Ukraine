"""Independent joins from real physical S7 and published search-container decoders to dated OSM
way and endpoint IDs. Contains no original data. Run only in a private LAB generation."""
import argparse, collections, hashlib, json, sqlite3, struct, sys
from pathlib import Path
from urllib.parse import quote
def check(v,m):
    if not v:raise ValueError(m)
def hc(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def uri(p):return 'file:'+quote(str(Path(p).resolve(strict=True)))+'?mode=ro&immutable=1'
def match(e,roads,profile,owner,way,a,b,key):
    check(e==(way,a,b,key),'typed OSM incidence/way or segment key mismatch')
    check((profile,owner,way) in roads,'geographically valid but unrelated street or owner')
def run(base,geo,search,field,pin):
    if hc(search/'EDITION.json')!=pin:raise ValueError('unqualified edition')
    sys.path.insert(0,str(base/'research/omega-native-open-blocker-001/omega_absolute_029/resource'))
    from read_domains029 import Index
    m=json.loads((search/'EDITION.json').read_bytes())
    historic=base/'research/omega-native-open-blocker-001/omega_absolute_029/resource/REGIONAL-SEARCH-DOMAINS-029.json'
    expected=json.loads(historic.read_bytes())['evidence'][m['domain']['profile']]['editions'][m['layout']]['build']['manifest']
    check(pin==expected,'does not match independent pinned historical physical edition')
    read=Index(base,search,pin,field)
    check(hc(geo)==m['domain']['geometry_sha256'],'unmatched source generation')
    sources=json.loads((search/'unicode-source.private.json').read_bytes());ways=set();profile=m['domain']['profile']
    lookup={}
    for z in sources:
        i=z['author_rd'];c=z['city_id'];lookup[i]=c
        for w,unused in z['ways']:ways.add((profile,(c,i),w))
    n=0;cc=0;seen=set();wrong=0;foreign=0;hasher=hashlib.sha256()
    db=sqlite3.connect(uri(field/'slots.sqlite'),uri=True);db.execute('attach database ? as source',(uri(geo),))
    try:
        q='select f.way,f.a,f.b,f.key,g.way_id,g.a,g.b,g.key from main.s5 f join source.segments g on f.key=g.key where f.panel=? and f.slot=?'
        neg_keys=sorted(ways)
        for i,refs in read.refs.items():
            c=lookup[i]
            for panel,slot,key in refs:
                result=db.execute(q,(panel,slot)).fetchall()
                check(len(result)==1 and result[0][3]==key,'ambiguous physical tuple')
                w,a,b,k,gw,ga,gb,gk=result[0];match((gw,ga,gb,gk),ways,profile,(c,i),w,a,b,k)
                seen.add((c,i,w));n+=1;hasher.update(json.dumps((panel,slot,k,w,a,b,c,i),separators=(',',':')).encode()+b'\n')
                if not wrong and a!=b:
                    try:match((gw,ga,gb,gk),ways,profile,(c,i),w,b,a,k)
                    except ValueError:wrong+=1
                    else:raise AssertionError('reversed physical endpoints accepted')
                if not foreign:
                    other=next((j for p,j,v in neg_keys if p==profile and (p,j,w) not in ways),None)
                    if other is not None:
                        try:match((gw,ga,gb,gk),ways,profile,other,w,a,b,k)
                        except ValueError:foreign+=1
                        else:raise AssertionError('wrong in-range owner accepted')
        check({(c,i,w) for _,(c,i),w in ways}==seen,'orphan way provenance')
    finally:db.close()
    return {'profile':profile,'layout':m['layout'],'physical_search_manifest_sha256':pin,'geo_sha256':hc(geo),'reads':n,'distinct_ways_by_owner':len(seen),'validated_rd':len(read.roads),'physical_bindings_sha256':hasher.hexdigest(),'genuine_semantic_negative_controls':{'reverse_typed_ends':wrong,'foreign_valid_street_assignment':foreign},'native':False,'full_dated_mp0':False}
if __name__=='__main__':
    a=argparse.ArgumentParser();[a.add_argument(k,type=Path) for k in ('base','geo','search','fields')];a.add_argument('pin');o=a.parse_args()
    print(json.dumps(run(o.base,o.geo,o.search,o.fields,o.pin),indent=2,sort_keys=True))
