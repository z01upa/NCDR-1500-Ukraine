#!/usr/bin/env python3
import argparse,json,struct,sys,zlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ncdr_mac import mp0,graph
from tools.PARCEL_PROVENANCE_VALIDATOR import file_sha,sha,table,row_at,inflate,EUZ
from tools.s4_field_291 import extract,OUT,NODE
from tools.ncdr221_replay import execute
from tools.ncdr220_spatial_probe import quantize
from tools.NCDR224_NATIVE_PARCEL_WRITER import new_s0,encode_s0_runs,serialize_parcel
from tools.NCDR224_INDEPENDENT_VERIFIER import s0,read
from tools.NCDR223_PARCEL_TREE_BUILDER import Parcel,insert_keep_interior

def reencode_existing(g):
    s4=bytearray()
    for pos,r in g["nodes"].items():
        if len(s4)!=10*pos:raise ValueError("noncontiguous physical envelopes")
        s4.extend(r["prefix"]);s4.extend(struct.pack("<"+"H"*len(r["refs"]),*r["refs"]));s4.extend(r["suffix"])
    s5=bytearray()
    for e in g["edges"]:
        s5.extend(struct.pack("<H",e["flags"]));s5.extend(e["opaque"])
        s5.extend(struct.pack("<HHI",e["ends"][0][1],e["ends"][1][1],e["length_word"]))
    return [encode_s0_runs(g["runs"]),bytes(s4),bytes(s5)]

def main():
    p=argparse.ArgumentParser()
    for n in ("euz","module-root","osm","out"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    out=a.out;out.mkdir(parents=True,exist_ok=True)
    def put(n,v):(out/("NCDR224_"+n+".json")).write_text(json.dumps(v,ensure_ascii=False,indent=2)+"\n")
    assert file_sha(a.euz)==EUZ
    expected_osm="0be7903302d8a82037d446d928f781ad3bb39829f9e1764d940d11e76e17b61c"
    assert file_sha(a.osm)==expected_osm
    header,rows,boxes=table(a.euz)
    old=[Parcel(str(i),b,struct.unpack_from("<IHH",rows,i*24+16)) for i,b in enumerate(boxes)]
    bounds=(3503826,4846189,3505132,4846899)
    ordered,path,_=insert_keep_interior(old,Parcel("Dnipro",bounds,None))
    placement={e.key:i for i,e in enumerate(ordered)}
    assert path[0]==placement["Dnipro"]
    small=sorted(range(len(old)),key=lambda i: old[i].extent[1])[:16]
    samples=sorted(set([0,1,6,10,14,886,1770,*path[:-1],*small]))
    moves=[]
    for i in path[:-1]:
        meta,packed=row_at(a.euz,rows,i)
        raw=inflate(packed,meta["raw_size"]);g=read(raw)
        moves.append(dict(old=i,new=placement[str(i)],extent=meta,packed_sha256=sha(packed),raw_sha256=sha(raw),
          geometry_sha256=sha(json.dumps(g["coordinates"]).encode()),edges=len(g["edges"]),
          status="ORIGINAL_INPUT_AND_MODEL_VERIFIED; NO_PHYSICAL_REWRITE",external_refs="UNKNOWN"))
    put("OLD_BLOCK_RELOCATION_AUDIT",dict(path=path,moves=moves,original_source_sha256=EUZ,
        affected_external_links="not audited; unchanged bytes in original do not prove rewritten links"))
    by_file=sorted(old,key=lambda e:e.extent[0])
    cursor=114+28*len(old)
    for e in by_file:
        off,raw_n,n=e.extent
        if off!=cursor:raise ValueError("stock byte streams not contiguous")
        cursor+=n
    assert cursor==a.euz.stat().st_size
    gap=28*(len(ordered)-len(old))
    put("EXTENT_INTEGRATION",dict(status="DRY_RUN_ONLY",new_ordinal=placement["Dnipro"],new_extent=None,
        original_first_stream=114+28*len(old),packed_original_order_contiguous=True,original_eof=cursor,
        old_stream_delta_if_original_physical_stream_order_retained=gap,
        future_new_offset_if_appended=cursor+gap,offset_is_conditional_not_written=True,
        remap= moves,section_or_companion_ordinal_rewrite="UNKNOWN",gates=["a valid new compressed parcel","prove external ordinal dependencies"]))
    summary=[]; compression=[]
    for i in samples:
        meta,packed=row_at(a.euz,rows,i); raw=inflate(packed,meta["raw_size"])
        g=read(raw); gen=reencode_existing(g)
        checks=[u==g["sections"][j] for u,j in zip(gen,(0,4,5))]
        if not all(checks):raise ValueError("stock byte round-trip mismatch")
        summary.append(dict(ordinal=i,payload_sha256=sha(raw),counts=[n for _,n in g["index"]],
           s0_runs=len(g["runs"]),roundtrip=dict(S0=checks[0],S4_opaque_preserved=checks[1],S5_opaque_preserved=checks[2]),
           distinct_same_xy=len(g["coordinates"])-len(set(g["coordinates"])),
           zero_length_words=sum(e["length_word"]==0 for e in g["edges"])))
        hdr=int.from_bytes(packed[:2],"big")
        assert (packed[0]&15)==8 and not packed[1]&32 and hdr%31==0
        assert int.from_bytes(packed[-4:],"big")==zlib.adler32(raw)
        compression.append(dict(ordinal=i,zlib_header=packed[:2].hex(),adler32=packed[-4:].hex(),decoded_hash=sha(raw),decoded_length=len(raw),packed_length=len(packed)))
    put("S0_S4_S5_SERIALIZATION",dict(samples=summary,status="STOCK_SECTION_ROUNDTRIP",
      scope="S0 decoded coordinates and original run partitions; S4 and S5 reserialized preserving unresolved per-record fields, not an encoder for new S4/S5"))
    put("COMPRESSED_PAYLOAD_VALIDATION",dict(stock=compression,status="ORIGINAL_STREAMS_VERIFIED",new_dnipro_packed_bytes=None))
    from tools.ncdr224_osm import build
    driving,qa=build(a.osm.read_bytes())
    src=graph.from_osm(a.osm)
    xy={v["id"]:quantize((v["lon"],v["lat"])) for v in src["nodes"]}
    originals={v["id"]:[v["lon"],v["lat"]] for v in src["nodes"]}
    collapsed=[dict(source_osm_object=e["id"],highway=e["attributes"]["highway"],
        nodes=[e["a"],e["b"]], original_geometry=[originals[e["a"]],originals[e["b"]]],
        quantized_geometry=[xy[e["a"]],xy[e["b"]]], action="not emitted; source retained",
        reason=next((x["reason"] for x in driving["excluded_segments"] if x["segment"]==e["id"]),
             next((x["reason"] for x in driving["excluded_ways"] if x["way"]==int(e["way"])),
             "quantization policy, unresolved zero-length edge")),
        oem_format_evidence="no new-edge zero-length rule established",
        topology_before="two distinct source OSM node identities",
        topology_after="not merged, omitted from this candidate")
        for e in src["edges"] if xy[e["a"]]==xy[e["b"]]]
    coincidences={str(p):[k for k,v in xy.items() if v==p] for p in xy.values() if list(xy.values()).count(p)>1}
    put("QUANTIZATION_AUDIT",dict(source=expected_osm,collapsed=collapsed,original_coordinate_collisions=coincidences,
        candidate_controls=qa))
    drive_points={v["id"]:tuple(v["quantized_xy"]) for v in driving["nodes"]}
    ids=sorted(drive_points,key=drive_points.get)
    pts=[drive_points[i] for i in ids]
    assert all(bounds[0]<=x<=bounds[2] and bounds[1]<=y<=bounds[3] for x,y in pts)
    section=new_s0(pts)
    assert s0(section,len(pts))[0]==pts
    rom=extract(a.module_root)
    vm,ram,ev=execute(rom,section,0x0304D6F0,0x0304D7E2,dict(r5=len(pts),r6=NODE),
        watch=((NODE,NODE+14,"NEW_S0_SECTION_PREFIX"),(OUT,OUT+24,"NATIVE_COORDINATE_OUTPUT_PREFIX")),
        out=12*len(pts))
    observed=[(x,y) for x,y,_ in struct.iter_unpack("<iiI",ram)]
    assert observed==pts
    s6_result=[]
    for bid,expected_n in ((6,0),(1770,51)):
        rr=mp0.raw_block(a.euz,bid)
        if struct.unpack_from("<H",rr,26)[0]!=expected_n:raise ValueError("unexpected S6 control count")
        stop=0x0304DDC0 if expected_n==0 else 0x0304DD9E
        _,mem,trace=execute(rom,rr[:46],0x0304DD8E,0x0304DD9C,dict(r9=NODE,r8=OUT),
          watch=((NODE+26,NODE+28,"S6_COUNT"),(OUT+0x40,OUT+0x44,"CONTEXT_COUNT")),
          stop=stop,out=0x44)
        assert int.from_bytes(mem[0x40:0x44],"little")==expected_n
        s6_result.append(dict(ordinal=bid,raw_sha256=sha(rr),actual_count=expected_n,branch_target=hex(stop),trace=trace))
    put("S6_OPTIONALITY_SH4",dict(status="HOST_PERTURBATION_BRANCH_ONLY",controls=s6_result,
        scope="S6 zero-count dispatcher skip is supported; omission safety for new roads or routing not established"))
    (out/"DNIPRO_EXPERIMENTAL_S0_ONLY.bin").write_bytes(section)
    put("OEM_SH4_TRACE",dict(status="HOST_PERTURBATION_S0_SECTION_ONLY",not_executed=["full payload dispatch","new native S4/S5","OEM route"],
       entry="0x0304D6F0",rom_sha256=sha(rom),osm_sha256=expected_osm,geometry_fixture=dict(osm_node_ids=ids,
       scope="coordinate-only section for retained graph nodes; no native edge or routing"),
       s0_sha256=sha(section),ram_sha256=sha(ram),expected_xy=pts,actual_xy=observed,steps=vm.steps,trace=ev))
    neg={}
    def test(name,fn):
        try:fn()
        except (ValueError,struct.error) as err:neg[name]=str(err)
        else:raise AssertionError(name)
    test("S0 unsorted",lambda:new_s0(pts[::-1]))
    test("duplicate and resulting collapsed road",lambda:new_s0([pts[0]]*2))
    test("S0 incorrect count",lambda:s0(section,1))
    test("S0 truncated",lambda:s0(section[:-1],2))
    orig=mp0.raw_block(a.euz,1770)
    orig_index=read(orig)["index"]
    def altered(at,b):
        v=bytearray(orig);v[at:at+len(b)]=b;return bytes(v)
    test("bad section offset",lambda:read(altered(0,b"\x00\x00")))
    test("bad S4 degree",lambda:read(altered(orig_index[4][0],b"\x00")))
    test("S5 endpoint missing",lambda:read(altered(orig_index[5][0]+6,b"\xff\xff")))
    _,packed=row_at(a.euz,rows,1770)
    test("zlib corrupt",lambda:inflate(packed[:-1]+bytes([packed[-1]^1]),len(orig)))
    test("zlib wrong decoded extent",lambda:inflate(packed,len(orig)+1))
    test("serialization cannot bypass unknown attributes",serialize_parcel)
    put("NEGATIVE_TESTS",neg)
    assert file_sha(a.euz)==EUZ and file_sha(a.osm)==expected_osm
    put("TEST_RESULTS",dict(original_stock_controls=len(summary),negative_tests=len(neg),new_s0_sh4=True,
         full_payload=False,status="BLOCKED_SERIALIZATION",s0_section_sha256=sha(section)))
if __name__=="__main__":main()
