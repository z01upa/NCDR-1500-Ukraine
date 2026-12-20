"""Strictly read-only DECODE of O22's twenty additional role-reordered points; no author map output."""
import argparse, collections, functools, hashlib, importlib.util, json, sqlite3, struct, sys, zipfile
from decimal import Decimal
from pathlib import Path
from osm_index_023 import canon
from road_semantics_023 import restriction

def sha(b): return hashlib.sha256(b).hexdigest()
def check(b,m):
    if not b: raise ValueError(m)
def open_db(path):return sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True)
def audit(base,archive,h26,current):
    base=Path(base);p=base/"research/omega-native-open-blocker-001/map_factory_002/h26_metric_readback.py"
    check(sha(p.read_bytes())=="af03b278333fe65f4ec8d5b293e950205f21cbde8036b2dede922ce299d9a80d","reader")
    spec=importlib.util.spec_from_file_location("o23_pinned_reader",p);rd=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=rd;spec.loader.exec_module(rd)
    wire=(p.parent/"H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab").read_bytes()
    check(sha(wire)=="2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f","protected MP0")
    with Path(archive).open("rb") as f:check(hashlib.file_digest(f,"sha256").hexdigest()=="a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36","archive")
    with zipfile.ZipFile(archive) as z:x=z.read("FINAL-CROSSWALK.private.json")
    check(sha(x)=="1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7","crosswalk")
    def refs(c,k,i):return list(c.execute("select target_kind,target_id,role from refs where owner_kind=? and owner_id=? order by ordinal",(k,i)))
    def nodes(c,w):return [n for k,n,r in refs(c,'way',w)]
    def obj(c,k,i):return c.execute("select version,stamp,lon_e7,lat_e7,tags from objects where kind=? and id=?",(k,i)).fetchone()
    grids=rd.word(wire,86,4)
    @functools.cache
    def parcel(i):
        check(0<=i<grids,"parcel");a,b,c,d,o,n,m=struct.unpack_from("<4iI2H",wire,114+24*i)
        return rd.parse_parcel(rd.decode_stream(wire[o:o+m],n),(o,n,m),(a,b,c,d),2976)
    a,b=open_db(h26),open_db(current)
    try:
        source={key:json.loads(cx.execute("select value from manifest where key='receipt'").fetchone()[0])["source_sha256"]
                for key,cx in (("archived",a),("compared",b))}
        check(source["archived"]=="a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741","historical index")
        rels=[];wanted=set()
        for i,j in a.execute("select id,tags from objects where kind='relation'"):
            t=json.loads(j);ms=refs(a,"relation",i)
            if restriction(t,ms)!=("POINT_DECLARED_ROLES_DIFFERENT_ORDER",[]):continue
            byrole={r:n for k,n,r in ms};fr,via,to=[byrole[x] for x in ("from","via","to")]
            rels.append((i,fr,via,to));wanted.update(((fr,via),(to,via)))
        check(len(rels)==20,"O22 20 candidates not recovered")
        cross=collections.defaultdict(list)
        for row in json.loads(x)["records"]:
            w,idx,n1,n2,*_=row
            for n in (n1,n2):
                if (w,n) in wanted:cross[w,n].append(row)
        out=collections.Counter();same=collections.Counter();masks=set();proof=[];all_phys=set()
        for i,fr,via,to in rels:
            if obj(b,"relation",i) is None:same["relation_absent_in_compared_scope"]+=1
            elif obj(a,"relation",i)!=obj(b,"relation",i) or refs(a,"relation",i)!=refs(b,"relation",i):same["relation_changed"]+=1
            elif any(obj(a,"way",w)!=obj(b,"way",w) or refs(a,"way",w)!=refs(b,"way",w) for w in (fr,to)):same["relation_unchanged_but_member_way_changed"]+=1
            else:same["relation_and_member_ways_same_exposed_metadata_tags_and_order"]+=1
            pairs=[cross[w,via] for w in (fr,to)]
            if not all(len(pair)==1 for pair in pairs):
                out["absent_or_ambiguous_crosswalk_occurrence"]+=1;continue
            heads=[];phys=set();local_masks=set()
            for pair in pairs:
                w,idx,n1,n2,fwd,h0,h1,copies=pair[0];ns=nodes(a,w)
                check(ns[idx:idx+2]==[n1,n2] and n1!=n2 and (n1<n2)==fwd,"foreign occurrence")
                ends=sorted((n1,n2));keys=list(map(tuple,(h0,h1)));vs=ends.index(via);loc=None
                coords={n:tuple(int((Decimal(v)/100).to_integral_value()) for v in obj(a,"node",n)[2:4]) for n in ends}
                check(len(copies)==len({p for p,h in keys}) and {c[0] for c in copies}=={p for p,h in keys},"missing seam")
                for p,e,*es in copies:
                    block=parcel(p);edge=block.edges[e];phys.add((p,e))
                    check(tuple(map(tuple,es))==edge.ends,"wrong canonical S5")
                    for side,(n,(home,h),(ext,slot)) in enumerate(zip(ends,keys,edge.ends,strict=True)):
                        check(parcel(home).positions[h]==coords[n] and ext==(home!=p),"source-to-S4")
                        if ext:check(block.foreign[slot]==coords[n],"external incidence")
                        else:check(slot==h and block.heads[h][e]==side,"local incidence")
                    check(rd.model(coords[n1],coords[n2])[0]==edge.length,"metric")
                    if p==keys[vs][0]:loc=(keys[vs],e,vs);local_masks.add(edge.detail[2+vs])
                check(loc is not None,"unresolved head");heads.append(loc)
            if heads[0][0]!=heads[1][0] or heads[0][1]==heads[1][1]:
                out["not_distinct_arms_on_one_head"]+=1;continue
            all_phys.update(phys);masks.update(local_masks);proof.append([i,heads,sorted(phys)])
            out["distinct_S5_on_same_S4_checked"]+=1
        return dict(cohort="All twenty O22 simple reordered role declarations",sources=source,
                    candidate_count=len(rels),physical_outcomes=dict(out),compared_source_outcomes=dict(same),
                    unique_physical_S5_on_success=len(all_phys),selected_stored_endpoint_masks=sorted(masks),
                    physical_witness_sha256=sha(canon(proof).encode()),mp0_changed=False,permissions_written=0,
                    caveat="Matching relation and member ways is not proof of equal node positions, all restrictions, native encoding or driveability.")
    finally:a.close();b.close()
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("base","archive","h26","current"):p.add_argument(k,type=Path)
    a=p.parse_args();print(json.dumps(audit(a.base,a.archive,a.h26,a.current),sort_keys=True,indent=2))

