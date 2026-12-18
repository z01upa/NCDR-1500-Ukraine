"""Independently reissue exact source/RD bindings from the H26 MP0 bytes, not its writer."""
import argparse
from collections import Counter, defaultdict
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import zipfile
import zlib

OLD_GRAPH = "87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0"
SOURCE = "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
OLD_LEDGER = "b5c33848cc1284677ed8aa92a865cf809724907443210173f219526c00eb822f"
TYPED = "fb8288caf7622014e08b8ddb869cf1961db269fa83353eec3860b603ced0177e"
H23_ARCHIVE = "b2a0f790a584129b45924071142719696759f57d522876998e97d28d616ddecc"
READER = "773f658ae1a67368eee1cd91fae72dbc94fc57496b9d5e9623b0e13bfdbce90c"
LAB_PREFIX = b"(*$SIEMENS&^)NO_GO"
LOGICAL = 114_653
OWNED_RD = 43_374
ORIGINAL_RECIPROCAL_S7 = 812
CANONICAL_CONTROL = 0x00013018

def need(flag, reason):
    if not flag:
        raise ValueError(reason)

def sha(x):
    return hashlib.sha256(x).hexdigest()

def canon(obj):
    return json.dumps(obj,sort_keys=True,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode()

def strict_json(data):
    def pairs(xs):
        v=dict(xs); need(len(v)==len(xs),"duplicate JSON keys")
        return v
    return json.loads(data,object_pairs_hook=pairs)

def identity_reader(path):
    import importlib.util
    # Exact unchanged verifier from H21 graph_scope.READER_PIN.
    need(sha(path.read_bytes())==READER,"unpinned independent S4/S5 reader")
    spec=importlib.util.spec_from_file_location("h26_unchanged_wire_reader",path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.read

def read_s7(raw, count, n_edges):
    need(len(raw)==7*count,"S7 count/extent")
    rows=[(edge,rd) for edge,tag,rd in struct.iter_unpack("<HBI",raw)
          if tag==0 and edge<min(n_edges,4096) and rd<2976]
    need(len(rows)==count and all(x<y for x,y in zip(rows,rows[1:])),
         "S7 tag/reference/order")
    need(len({s5 for s5,_ in rows})==len(rows),"multiple S7 ownership for one S5")
    return rows

def parse_graph(data, read, *, new, version=None):
    need(data.startswith(LAB_PREFIX) and len(data)>=114,"incorrect laboratory marker")
    if new:
        need(data[:86]==version,"opaque MP0 header or +64 changed")
    total, payload=struct.unpack_from("<II",data,86)
    repeated=struct.unpack_from("<H",data,112)[0]
    need(1<=total<=128 and total==repeated and 114+28*total<=len(data),
         "bad MP0 laboratory catalogue extent")
    cursor=114+28*total
    need(not any(data[114+24*total:cursor]),"nonzero unsupported parallel catalogue")
    if new:
        need(payload in (0,len(data)-cursor), "bad MP0 +90 payload size")
        # zero is carried from old geometry-only lab OMEGA fixture (not stock acceptance)
    parcels=[]
    for i in range(total):
        w,s,e,n,off,raw_size,compressed=struct.unpack_from("<iiiiIHH",data,114+24*i)
        need(w<=e and s<=n and off==cursor and raw_size>=46 and compressed>0 and off+compressed<=len(data),
             "invalid physical graph catalogue")
        z=zlib.decompressobj()
        try: raw=z.decompress(data[off:off+compressed],raw_size+1)
        except zlib.error as e: raise ValueError("invalid MP0 deflate stream") from e
        need(z.eof and not z.unused_data and not z.unconsumed_tail and len(raw)==raw_size,
             "MP0 decompression extent mismatch")
        g=read(raw)
        need(all(not g["sections"][j] and not g["index"][j][1] for j in (1,3,6,8,9,10)),
             "unexpected new graph sections")
        if not new:
            need(not g["sections"][7] and g["index"][7][1]==0,"base is not H23")
        xy=g["coordinates"]
        need(xy and (min(x for x,y in xy),min(y for x,y in xy),max(x for x,y in xy),max(y for x,y in xy))==(w,s,e,n),
             "catalogue bbox and S0 differ")
        need(len(g["edges"])<=4096 and len(set(g["secondary"]))==len(g["secondary"]),"wire key/secondary domain")
        need(all(xy[j]==xy[j+1] for j,v in g["nodes"].items() if len(v["prefix"])==4),
             "long S4 continuation coordinate")
        bbox=(w,s,e,n)
        need(not any(max(w,r[0][0])<=min(e,r[0][2]) and max(s,r[0][1])<=min(n,r[0][3])
                     for r in parcels),"overlap in new catalogue")
        parcels.append((bbox,g,read_s7(g["sections"][7],g["index"][7][1],len(g["edges"])),len(raw)))
        cursor+=compressed
    need(cursor==len(data),"stale graph trailing bytes")
    root=tuple(struct.unpack_from("<iiii",data,94))
    need(root==(min(x[0][0] for x in parcels),min(x[0][1] for x in parcels),
           max(x[0][2] for x in parcels),max(x[0][3] for x in parcels)),"MP0 root scope")
    return parcels

def map_source_nodes(old, old_rows, new):
    by_id={}; old_key={}
    for w,o,a,b,same,ha,hb,copies in old_rows:
        need(type(same) is bool and same==(a<b),"old source orientation")
        for node, head in zip(sorted((a,b)),(ha,hb),strict=True):
            p,i=head; h=(p,i)
            need(i in old[p][1]["nodes"],"baseline not a true S4 head")
            loc=old[p][1]["coordinates"][i]
            need(by_id.setdefault(node,loc)==loc,"source-node old XY conflict")
            need(old_key.setdefault(h,node)==node,"source-node old head alias")
    need(len(old_key)==len(by_id)==sum(len(g["nodes"]) for _,g,_,_ in old),"old S4 census gap")
    nodes_xy=defaultdict(list)
    for n,xy in by_id.items(): nodes_xy[xy].append(n)
    new_xy=defaultdict(list)
    for p,(_,g,_,_) in enumerate(new):
        for h in g["nodes"]: new_xy[g["coordinates"][h]].append((p,h))
    need(nodes_xy.keys()==new_xy.keys(),"new source coordinate coverage")
    source_to_head={}; head_to_source={}
    for xy in nodes_xy:
        group=sorted(new_xy[xy]); ids=sorted(nodes_xy[xy])
        need(len({p for p,_ in group})==1 and len(group)==len(ids),"coincident source group split/lost")
        for head,node in zip(group,ids,strict=True):
            source_to_head[node]=head
            head_to_source[head]=node
    return source_to_head,head_to_source,new_xy

def graph_rows(parcels, node_map, head_source, by_xy):
    rows=defaultdict(list)
    for p,(_,g,_,_) in enumerate(parcels):
        seen_s2=set()
        for i, rec in enumerate(g["edges"]):
            e=rec["ends"]; mapped=[]
            for side,(foreign,j) in enumerate(e):
                if foreign:
                    owners=by_xy[g["secondary"][j]]
                    need(len(owners)==1 and owners[0][0]!=p,"ambiguous or local S2 target")
                    h=owners[0]
                    seen_s2.add(j)
                else:
                    h=(p,j)
                    node=g["nodes"][j]
                    lane=node["refs"].index(i)
                    pre=node["prefix"]
                    if len(pre)==4:
                        ok=pre[0]==len(node["refs"]) and not pre[1]>>len(node["refs"]) and not any(pre[2:]) and (pre[1]>>lane)&1==side
                    else:
                        ok=len(pre)==2 and pre[1]==0 and (pre[0]>>(4+lane))&1==side
                    need(ok and not any(node["suffix"]),"bad S4→S5 orientation or flags")
                mapped.append(head_source[h])
            a,b=mapped
            need(a<b and sum(f for f,_ in e)<=1,"wrong S5 decoded orientation")
            rows[(a,b)].append((p,i,rec))
        need(seen_s2==set(range(len(g["secondary"]))),"unreferenced new S2 row")
    for (a,b), copies in rows.items():
        owners={node_map[a][0],node_map[b][0]}
        need(len(copies)==len(owners) and {p for p,_,_ in copies}==owners,
             "lost/duplicated edge copy across its physical owners")
    return rows

def fields(e):
    return e["flags"]&~0x3000, e["opaque"], e["length_word"]

def crosswalk(old, old_rows, new):
    node_map,head_source,new_xy=map_source_nodes(old,old_rows,new)
    physical=graph_rows(new,node_map,head_source,new_xy)
    used=set(); canonrows=[]; old_keys={}; new_keys={}
    original_reciprocals=0; added_reciprocals=0
    for w,o,a,b,same,ha,hb,old_copies in old_rows:
        key=(min(a,b),max(a,b))
        need(key not in used and key in physical,"missing or duplicate source occurrence")
        used.add(key)
        new_copies=physical[key]
        need(len(new_copies)>=len(old_copies),"lost prior reciprocal copy")
        original_reciprocals+=len(old_copies)==2
        added_reciprocals+=len(new_copies)>len(old_copies)
        original=set()
        for p,i,x,y in old_copies:
            r=old[p][1]["edges"][i]
            need([list(z) for z in r["ends"]]==[x,y],"old crosswalk endpoint mismatch")
            original.add(fields(r))
        need(len(original)==1 and {fields(r) for _,_,r in new_copies}==original,
             "S5 non-ownership fields changed")
        wire=[[p,i,*[list(v) for v in r["ends"]]] for p,i,r in sorted(new_copies)]
        identity=(w,o,a,b)
        old_keys[identity]=[(x[0],x[1]) for x in old_copies]
        new_keys[identity]=[(x[0],x[1]) for x in wire]
        canonrows.append([w,o,a,b,same,list(node_map[key[0]]),list(node_map[key[1]]),wire])
    need(len(canonrows)==len(used)==len(physical)==LOGICAL,"missing/extraneous logical source edge")
    return sorted(canonrows),old_keys,new_keys,len(node_map),original_reciprocals,added_reciprocals

def verify_s7(typed, old_keys, new_keys, new, rd_cities):
    need(sha(canon(typed))==TYPED and typed["graph_sha256"]==OLD_GRAPH and typed["release"]=="NO_GO",
         "not old authenticated typed data")
    reverse={pk:oid for oid,keys in old_keys.items() for pk in keys}
    need(len(reverse)==sum(map(len,old_keys.values())),"old duplicate physical binding")
    expected=defaultdict(list)
    associations={}; copies_by_rd=Counter(); old_two=new_two=0
    for frozen, (city,rd,refs) in typed["records"].items():
        need(0<=rd<len(rd_cities) and city==rd_cities[rd],"city/RD slots switched")
        good=[(p,s5) for tag,p,s5 in refs if tag=="S5_EDGE"]
        need(len(good)==len(refs) and all(pk in reverse for pk in good),"old typed key space")
        ids={reverse[pk] for pk in good}
        need(len(ids)==1,"old typed ownership crossed source identities")
        oid=ids.pop()
        need(sorted(good)==sorted(old_keys[oid]) and oid not in associations,"old copy ownership incomplete")
        associations[oid]=(frozen,city,rd)
        old_two+=len(good)==2
        new_two+=len(new_keys[oid])==2
        for p,i in new_keys[oid]:
            expected[p].append((i,rd))
            copies_by_rd[rd]+=1
    need(old_two==ORIGINAL_RECIPROCAL_S7 and new_two>=old_two and len(associations)==OWNED_RD and
         len(copies_by_rd)==len(rd_cities)==2976,"lost expected S7/RD scope")
    for p,(_,_,observed,_) in enumerate(new):
        need(observed==sorted(expected[p]),f"S7 mismatch in new parcel {p}")
    pivot=divmod(CANONICAL_CONTROL,4096)
    oid=reverse[pivot]
    need(associations[oid][1:]==(0,1106),"Kosmichna old graph anchor missing")
    return dict(logical_associations=len(associations),physical_associations=sum(copies_by_rd.values()),
                old_reciprocal_associations=old_two,new_reciprocal_associations=new_two,
                preserved_old_rd_keys=len(copies_by_rd),pivot_h26_keys=[f"0x{(p<<12)|i:08x}" for p,i in new_keys[oid]],
                pivot_h23_dual_key=f"0x{CANONICAL_CONTROL:08x}",pivot_same_source_identity=associations[oid][0])

def load_h23(p):
    blob=p.read_bytes()
    need(sha(blob)==H23_ARCHIVE,"not the exact H23 eight-resource package")
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        m=strict_json(z.read("H23-MANIFEST.json"))
        need(m["release"]=="NO_GO" and m["drivable"] is False and m["native_accepted"] is False and
             set(m["resources"])=={"CT","CL","CTY","RT","RL","RD","MP0","FEA"},"wrong base ledger")
        names={k:v["name"] for k,v in m["resources"].items()}
        need(len(z.namelist())==len(set(z.namelist())) and set(z.namelist())==set(names.values())|
             {"H23-MANIFEST.json","ATTRIBUTION.txt"},"wrong H23 catalogue members")
        resources={k:z.read(n) for k,n in names.items()}
        need(all(sha(resources[k])==v["physical_sha256"] and len(resources[k])==v["physical_bytes"]
                 for k,v in m["resources"].items()),"wrong H23 physical pin")
    return m,resources

def zip1(data):
    magic,stride,total,maximum=struct.unpack_from("<4sIII",data)
    need(magic==b"zip\x01" and stride==3072 and 94<=total<=4*1024*1024,"wrong ZIP1 prefix")
    count=(total+stride-1)//stride
    offsets=struct.unpack_from(f"<{count+1}I",data,16)
    need(offsets[0]==16+4*(count+1) and offsets[-1]==len(data),"wrong ZIP1 offset bounds")
    result=[]; actual_max=0
    for i,(start,end) in enumerate(zip(offsets,offsets[1:])):
        want=min(stride,total-i*stride)
        need(end>start and end<=len(data) and end-start!=want,"ZIP1 logical/physical span")
        d=zlib.decompressobj()
        try: raw=d.decompress(data[start:end],want+1)
        except zlib.error as e: raise ValueError("bad ZIP1 checksum or stream") from e
        need(d.eof and not d.unused_data and not d.unconsumed_tail and len(raw)==want,"ZIP1 exact readback")
        result.append(raw)
        actual_max=max(actual_max,end-start)
    need(maximum==actual_max,"wrong ZIP1 maximum stored span")
    return b"".join(result),count

def fea_bounds(b):
    count,=struct.unpack_from(">I",b,88)
    need(1<=count<=8 and len(b)>=100+76*count,"FEA descriptor catalogue extent")
    cells=[]
    for i in range(count):
        off=100+76*i
        nx,ny=struct.unpack_from(">II",b,off+24)
        start,=struct.unpack_from(">I",b,off+72)
        end=start+10*(nx*ny+1)
        need(nx>0 and ny>0 and off+76<=start<end<=len(b),"FEA grid directory bounds")
        row=list(struct.iter_unpack(">IIH",b[start:end]))
        need(row[0][0]==end and row[-1][0]<=len(b) and row[-1][1:]==(0,0),
             "FEA level terminal extent")
        need(all(a[0]<=c[0] and (a[0]==c[0])==(a[1]==a[2]==0) and a[1]>=c[0]-a[0]
                 for a,c in zip(row,row[1:])),"FEA negative span or empty cell")
        cells.append(nx*ny)
    return cells

def check_resource_set(h23, candidate, prior, run_search):
    good={}
    decoded={}
    blocks=0
    by_member=prior["resources"]
    need(set(candidate)==set(h23)-{"MP0"},"not seven unchanged H26 map members")
    for k,new in sorted(candidate.items()):
        need(new==h23[k],f"{k} resource byte content changed")
        x=by_member[k]
        row=dict(physical_sha256=sha(new),bytes=len(new),physically_identical_to_h23=True)
        if k=="FEA":
            row.update(level_directory_cells=fea_bounds(new),checks="structural cardinality/endpoints; no native render")
        elif k=="RD":
            row["logical_sha256"]=sha(new)
            decoded[k]=new
        else:
            logical,n=zip1(new)
            blocks+=n
            decoded[k]=logical
            row.update(logical_sha256=sha(logical),zip1_blocks=n)
        if k!="FEA":need(row["logical_sha256"]==x["logical_sha256"],f"{k} logical readback changed")
        good[k]=row
    cty=decoded["CTY"]; cl=decoded["CL"]
    need(struct.unpack_from("<HII",cty,84)==(3,2,450) and len(cty)==450,"CTY extent")
    for i,label in enumerate((b"KHARKIV",b"PISOCHYN")):
        off=94+178*i
        no,=struct.unpack_from("<H",cty,off)
        cli,name,_=struct.unpack_from("<I36sI",cl,94+44*i)
        need(no==cli==i and cty[off+34:off+70].split(b"\0")[0]==name.split(b"\0")[0]==label,
             "CTY/CL zone or locality ordinal differs")
    s=run_search(decoded)
    flattened=(sum(x["rd_rows"] for x in s["domains"].values()),sum(x["prefixes"] for x in s["domains"].values()))
    need(flattened==(2976,30170) and s["canonical_city_kosmichna"] and s["cross_city_equal_names"]==72,
         "address domain/search regression")
    return dict(unchanged_resources=good,logical_host_lookup=s,exact_street_keys=flattened[0],
                street_prefixes=flattened[1],zip1_total_readback_blocks=blocks,
                cty_cl_city_ordinal_joins=2,native_search_verified=False,native_render_verified=False)

def verify_claim(claimed, rows, summary):
    need(claimed["records"]==rows,"compiler crosswalk differs from independent bytes-to-source traversal")
    a=claimed["summary"]
    need(all(a[k]==v for k,v in summary.items() if k in a),
         "compiler crosswalk header disagrees with independent traversal")
    need(all(a[k]==summary[k] for k in ("source_sha256","mp0_sha256","logical_edges","physical_s5","records_sha256")),
         "incomplete compiler crosswalk proof")

def run(args):
    base, resources=load_h23(args.h23_archive)
    old_blob=resources["MP0"]
    new_blob=args.h26_graph.read_bytes()
    original=args.old_ledger.read_bytes()
    with args.source.open("rb") as stream:
        source_sha=hashlib.file_digest(stream,"sha256").hexdigest()
    need(sha(old_blob)==OLD_GRAPH and sha(original)==OLD_LEDGER and source_sha==SOURCE,"old source graph/ledger pins mismatch")
    old_ledger=strict_json(original)
    old_summary=old_ledger["summary"]; old_rows=old_ledger["records"]
    need(old_summary["source_sha256"]==SOURCE and old_summary["mp0_sha256"]==OLD_GRAPH and
         old_summary["records_sha256"]==sha(canon(old_rows)) and len(old_rows)==LOGICAL,"old crosswalk logical proof mismatch")
    reader=identity_reader(args.reader)
    old=parse_graph(old_blob,reader,new=False); new=parse_graph(new_blob,reader,new=True,version=old_blob[:86])
    need(new_blob[90:112]==old_blob[90:112],
         "old +90 scaffolding, whole-map extent or reserved bytes changed")
    rows,kold,knew,h,prev,added=crosswalk(old,old_rows,new)
    total=sum(map(len,knew.values()))
    summary=dict(schema="mp0-physical-crosswalk-v1",source_sha256=SOURCE,mp0_sha256=sha(new_blob),
                 logical_edges=len(rows),source_heads=h,physical_s5=total,reciprocal_pairs=total-len(rows),
                 records_sha256=sha(canon(rows)),release="NO_GO",address_inference=False)
    if args.compiled_geometry:
        need(args.compiled_crosswalk is not None,"geometry is relevant only with its compiler crosswalk")
        compiler_graph=args.compiled_geometry.read_bytes()
        need(compiler_graph[:114]==new_blob[:114],"S7 assembly changed the compiler's MP0 preamble")
        compiled=parse_graph(compiler_graph,reader,new=True,version=old_blob[:86])
        need(len(compiled)==len(new),"S7 assembly changed compiler catalogue count")
        for (box,pg,ps7,_),(new_box,ng,_,_) in zip(compiled,new,strict=True):
            need(box==new_box and not ps7 and all(pg["sections"][j]==ng["sections"][j] and
                 pg["index"][j][1]==ng["index"][j][1] for j in range(11) if j!=7),
                 "integrated graph changed a compiler payload beyond S7")
        reference_summary=dict(summary,mp0_sha256=sha(compiler_graph))
    else:
        reference_summary=summary
    if args.compiled_crosswalk: verify_claim(strict_json(args.compiled_crosswalk.read_bytes()),rows,reference_summary)
    row_cities=tuple(x[0] for x in struct.iter_unpack("<IIiiii36s",resources["RD"][94:]))
    s7=verify_s7(strict_json(args.old_typed.read_bytes()),kold,knew,new,row_cities)
    if args.new_resource_dir:
        if args.new_resource_dir.is_symlink():
            raise ValueError("refuse symlinked candidate resource directory")
        candidate={k:(args.new_resource_dir/base["resources"][k]["name"]).read_bytes()
                   for k in resources if k!="MP0"}
        search_full=Path(__file__).resolve().parent.parent/"h22_process"
        if args.h22_dir:search_full=args.h22_dir
        sys.path.insert(0,str(search_full))
        from independent_search import run as independent_search
        member_receipt=check_resource_set(resources,candidate,base,independent_search)
    else:
        member_receipt=None
    if args.private_out:
        with args.private_out.open("xb") as f: f.write(canon(dict(summary=summary,records=rows))+b"\n")
    return dict(release="NO_GO",native_accepted=False,installable=False,h23_archive_sha256=H23_ARCHIVE,
                mp0_header_0_85_unchanged=True,mp0_version_plus64_unchanged=True,
                mp0_payload_declaration_plus90=struct.unpack_from("<I",new_blob,90)[0],
                old_graph_sha256=OLD_GRAPH,new_graph=summary,old_graph_reciprocal_edges=prev,
                added_graph_reciprocal_edges=added,old_catalogue_parcels=len(old),new_catalogue_parcels=len(new),
                new_max_raw_parcel_bytes=max(x[3] for x in new),new_overflow_parcels=0,
                compiler_crosswalk_verified=bool(args.compiled_crosswalk),
                integrated_non_s7_matches_compiled_geometry=bool(args.compiled_geometry),
                s7=s7,resource_comparison=member_receipt,
                proof_boundary="independent host source identity, byte/city/resource binding only")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("source","h23_archive","old_ledger","old_typed","h26_graph","reader"):p.add_argument(n,type=Path)
    p.add_argument("--compiled-crosswalk",type=Path)
    p.add_argument("--compiled-geometry",type=Path,help="intermediate pre-S7 MP0, if compiler evidence references it")
    p.add_argument("--new-resource-dir",type=Path)
    p.add_argument("--h22-dir",type=Path)
    p.add_argument("--private-out",type=Path,help="new local-only crosswalk, do not publish")
    print(json.dumps(run(p.parse_args()),sort_keys=True,indent=2))

if __name__=="__main__":
    main()
