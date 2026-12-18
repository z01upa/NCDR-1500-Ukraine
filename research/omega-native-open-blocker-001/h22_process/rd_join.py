"""Independently join each compiled RD provenance row to its full OSM occurrence."""
import json,sys
from pathlib import Path
from struct import unpack_from
from occurrence_binding import NEW,NEW_SOURCE,canon,make_binding,require_binding,sha,need

def run(base,out):
    ledger=(base/'dual-ledger.json').read_bytes()
    d=json.loads(ledger)
    src=(base/'DUAL-SOURCE.osm').read_bytes()
    rev=(base/'dual_build/LAB_REVISION.json').read_bytes()
    graph=sha((base/'DUAL-H6.mp0lab').read_bytes())
    need(sha(src)==NEW_SOURCE==d['summary']['source_sha256'] and graph==NEW==d['summary']['mp0_sha256'],'wrong source or graph')
    need(sha(canon(d['records']))==d['summary']['records_sha256'],'wrong crosswalk digest')
    b,keys,_=make_binding(src,d['records'],NEW,d['summary']['records_sha256'],sha(rev))
    pin=sha(canon(b)); require_binding(b,NEW,'9f42c7eb3cacf92c8f5e2cf1fa6ea954ae2bd73dd2055124553287b0f10f8d9a')
    rd=(out/'DUAL.NON_DRIVABLE.rdlogical').read_bytes()
    r=json.loads((out/'PRIVATE-RD-BINDINGS.json').read_bytes())
    need(sha(rd)==r['pins']['rd_sha256'] and r['pins']['mp0_sha256']==NEW
         and r['pins']['ledger_sha256']==sha(ledger),'wrong author revision')
    size=unpack_from('<I',rd,86)[0]; mappings=[]
    need(len(rd)==94+60*size,'RD extent')
    for w,v,o,a,z,city,ri,phy in r['records']:
        wire={(q<<12)|e for q,e in phy}
        ids={keys[n] for n in wire}
        need(len(ids)==1 and len(wire)==len(phy),'not one occurrence')
        ident=ids.pop(); row=b['records'][ident]
        need(row[0][:5]==[w,v,o,a,z] and {n for n,_ in row[1]}==wire,'occurrence or copy conflict')
        need(0<=ri<size and unpack_from('<I',rd,94+60*ri)[0]==city,'wrong city or RD ordinal')
        mappings.append([ident,city,ri])
    need(len({q[0] for q in mappings})==len(mappings),'duplicate occurrence')
    ordinals=len({q[2] for q in mappings})
    need(ordinals==size,'unreferenced RD ordinal')
    return dict(rd_sha256=sha(rd),graph_sha256=NEW,binding_sha256=pin,occurrence_rows=len(mappings),
                rd_ordinal_count=ordinals,unique_source_identity=True,
                mapping_sha256=sha(canon(sorted(mappings))),native_accepted=False)

if __name__=='__main__':
    print(json.dumps(run(*(Path(v) for v in sys.argv[1:])),indent=2,sort_keys=True))
