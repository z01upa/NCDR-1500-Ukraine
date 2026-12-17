#!/usr/bin/env python3
"""Rebuild three OEM catalogues, add data-derived Dnipro bbox; RAM only."""
import argparse,json,struct,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ncdr_mac import graph
from tools.NCDR223_PARCEL_TREE_BUILDER import Parcel,build
from tools.NCDR223_PARCEL_TREE_VALIDATOR import audit,binary,envelope,geometric,traverse,check_rect
from tools.PARCEL_PROVENANCE_VALIDATOR import table,DONOR,DNIPRO,EUZ,file_sha,sha,contains,validate,inflate,row_at
from tools.ncdr220_compiler_preflight import validate as osm_validate
from tools.ncdr221_replay import extent_bridge
from tools.ncdr222_replay import initialize,search
from tools.ncdr217_s0 import coord_reader
from tools.s4_field_291 import extract

KEY="DNIPRO:OSM-220"
SOURCE_SHA="0be7903302d8a82037d446d928f781ad3bb39829f9e1764d940d11e76e17b61c"
KNOWN={"EUZ.MP0":EUZ,"IZ.MP0":"6532140353fb3ec5a0776df9c0115bb00fe46be2c9c8e46041789884320cbf22",
"SCZ.MP0":"d80baf4f2227bd06d87f8815370b14f01562aa8e3bf491aa6db99cd0bfb4c97a"}
def resource_window(rom,header,rows):
    w=envelope(rows)
    n=len(rows)
    return initialize(rom,struct.pack("<4i",*w)+header[110:112]+struct.pack("<H",n))[0],w
def negative(fn,fragment):
    try:fn()
    except ValueError as e:
        if fragment not in str(e):raise
        return dict(status="PASS",reason=str(e))
    raise AssertionError("negative accepted: "+fragment)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("module-root","out","osm"):p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--files",nargs=3,type=Path,required=True)
    a=p.parse_args();rom=extract(a.module_root)
    a.out.mkdir(exist_ok=True,parents=True)
    def put(n,obj):(a.out/("NCDR223_"+n+".json")).write_text(json.dumps(obj,indent=2,ensure_ascii=False)+"\n")
    assert file_sha(a.osm)==SOURCE_SHA
    source=graph.from_osm(a.osm)
    stats=osm_validate(source)
    box=tuple(stats["quantized_bbox"])
    assert contains(box,DNIPRO)
    put("DNIPRO_RECTANGLE",dict(key=KEY,bbox=box,query=DNIPRO,units="signed WGS84 longitude/latitude × 100000",
         source="NCDR-220 pin; https://api.openstreetmap.org/api/0.6/map?bbox=35.044,48.463,35.048,48.466",
         sha256=SOURCE_SHA,attribution=source["attribution"],geometry_preflight=stats,
         semantics="bounds of connected and disconnected source road/path nodes with valid edges; no merging or deletion; not a car routing graph"))
    controls={};report={};neg={};counts=[];trace={}
    def replay(name,rs,w,win,point):
        oracle=[i for i,r in enumerate(rs) if contains(r,point)]
        ex,visited=traverse(rs,point,w)
        assert sorted(ex)==oracle,(name,ex,oracle)
        t=search(rom,binary(rs),win,point)
        assert ex==t["ordinals"] and sorted(set(visited))==t["actual_rectangle_ids"],(name,ex,t["ordinals"])
        assert t["ordinal_writes"] or not ex
        counts.append(name)
        return t
    for f in a.files:
        name=f.name; assert file_sha(f)==KNOWN[name]
        hdr,table_bytes,rows=table(f); w=envelope(rows)
        assert not geometric(rows,w)
        recs=[Parcel(str(i),r,struct.unpack_from("<IHH",table_bytes,24*i+16)) for i,r in enumerate(rows)]
        baseline_sample=rows[0]
        points=[DONOR,((baseline_sample[0]+baseline_sample[2])//2,(baseline_sample[1]+baseline_sample[3])//2)]
        points=list(dict.fromkeys(points))
        rebuilt=build(recs); audit(recs,rebuilt,w)
        rebuilt_rows=[e.rectangle for e in rebuilt]; orig_w,_=initialize(rom,hdr[94:114])
        report[name]=dict(blocks=len(rows),source_sha256=KNOWN[name],original_table_sha256=sha(table_bytes),
             builder_table_roi_sha256=sha(binary(rebuilt_rows)),original_catalogue_no_prune_violations=True,
             reconstructed_no_prune_violations=True,moved_ordinal_count=sum(e.key!=str(i) for i,e in enumerate(rebuilt)))
        controls[name]=[]
        for point in points:
            x=replay(name+" original "+str(point),rows,w,orig_w,point)
            y=replay(name+" built "+str(point),rebuilt_rows,w,orig_w,point)
            assert set(map(str,x["ordinals"]))=={rebuilt[i].key for i in y["ordinals"]}
            controls[name].append(dict(point=point,original=x["ordinals"],rebuilt=y["ordinals"],
                     original_source_ids=[rebuilt[i].key for i in y["ordinals"]]))
        if name!="EUZ.MP0":
            assert file_sha(f)==KNOWN[name]
            continue
        new=Parcel(KEY,box,None)
        candidate=build([*recs,new]); cr=[e.rectangle for e in candidate]
        wide,bounds=resource_window(rom,hdr,cr)
        mapping=audit(recs,candidate,bounds,expected_new=KEY)
        predicted=mapping[KEY]
        test_points={"dnipro":DNIPRO,"southwest":box[:2],"northeast":box[2:],
                     "outside_west":(box[0]-1,DNIPRO[1]),"outside_east":(box[2]+1,DNIPRO[1]),
                     "outside_south":(DNIPRO[0],box[1]-1),"outside_north":(DNIPRO[0],box[3]+1),
                     "kosice":DONOR,"other_original":points[-1]}
        for label,point in test_points.items():
            t=replay("candidate "+label,cr,bounds,wide,point)
            if label in ("dnipro","southwest","northeast"):
                assert t["ordinals"]==[predicted]
                assert any(e["value"]==predicted and e["pc"]=="0x03019C18" for e in t["ordinal_writes"])
            elif label.startswith("outside"):assert not t["ordinals"]
            else:
                assert {candidate[i].key for i in t["ordinals"]}=={str(i) for i,r in enumerate(rows) if contains(r,point)}
            trace[label]=t
        assert trace["kosice"]["ordinals"]==[1770]
        stock=search(rom,binary(rows),wide,DNIPRO);assert not stock["ordinals"]
        counts.append("root enlarged but parcel absent")
        neg["root enlarged but no matching child"]=dict(status="PASS",ordinals=stock["ordinals"],checked_count=len(stock["actual_rectangle_ids"]))
        neg["append without reordering"]=dict(status="PASS",violations=geometric([*rows,box],bounds))
        assert neg["append without reordering"]["violations"]
        wrong=candidate.copy(); wrong[0],wrong[predicted]=wrong[predicted],wrong[0]
        neg["incorrect split order"]=negative(lambda:audit(recs,wrong,bounds,KEY),"invalid subtree split")
        incorrect_extent=candidate.copy();incorrect_extent[predicted]=Parcel(KEY,box,recs[1770].extent)
        neg["new row uses donor extent"]=negative(lambda:audit(recs,incorrect_extent,bounds,KEY),"masquerades as payload")
        neg["fractional grid"]=negative(lambda:check_rect((box[0]+0.1,*box[1:])),"invalid fixed-point")
        meta,_,_,raw=validate(f)
        _,packed=row_at(f,table_bytes,1770)
        neg["wrong offset expectation"]=negative(lambda:validate(f,expected=dict(meta,offset=meta["offset"]+1)),"wrong offset")
        neg["wrong source resource"]=negative(lambda:validate(a.files[1],require_companion=False),"wrong donor region")
        neg["corrupt stream"]=negative(lambda:inflate(packed[:-1]+bytes([packed[-1]^1]),len(raw)),"bad compressed payload")
        s0,n0,s1=struct.unpack_from("<HHH",raw)
        coordinates=coord_reader(raw[s0:s1],n0,True)[0]
        assert not any(contains(box,p) for p in coordinates)
        neg["valid stock zlib is not Dnipro geometry"]=dict(status="PASS",decoded_sha256=sha(raw),s0_nodes_in_Dnipro=0)
        extent=extent_bridge(rom,table_bytes,meta)
        put("FILE_EXTENT_TRACE",dict(donor=meta,oem_isolated_extent=extent,dnipro=dict(ordinal=predicted,
             status="DNIPRO_EXTENT_NOT_AVAILABLE",extent=None,file_offset=None,not_executed="0x03019970 onward for this fixture")))
        put("PAYLOAD_VALIDATION",dict(donor_sha256=sha(raw),new_status="DNIPRO_PAYLOAD_NOT_READY",dnipro_extent=None,
             reason="No independently confirmed geographic parcel serializer for Dnipro; collapsed segment and distinct coincident nodes retained as unresolved.",
             statuses=dict(DNIPRO_PAYLOAD_DECODED=False,DNIPRO_OEM_CONSUMER_VERIFIED=False,WINCE_LIVE_VERIFIED=False,HARDWARE_VERIFIED=False)))
        (a.out/"NCDR223_EXPERIMENTAL_RAM_BBOX16.bin").write_bytes(binary(cr))
        put("PHYSICAL_ORDINAL_PROVENANCE",dict(status="DNIPRO_PHYSICAL_ORDINAL_EMITTED",mode="HOST_PERTURBATION",
          ordinal=predicted,source_identity=KEY,bbox=box,catalog_rows=len(cr),
          byte_offset_in_bbox16_ram=16*predicted,bbox16_bytes=struct.pack("<4i",*box).hex(),
          r5_output_write=trace["dnipro"]["ordinal_writes"],ram_bbox16_sha256=sha(binary(cr)),
          old_ordinal_to_ram_ordinal=[mapping[str(i)] for i in range(len(rows))],
          unchanged_old_index_count=sum(mapping[str(i)]==i for i in range(len(rows))),
          warning="RAM ordinal and remap, not a registered physical file or permission to rewrite cross-references. Candidate has no Dnipro extent."))
        assert file_sha(f)==KNOWN[name]
    put("DNIPRO_SH4_TRACE",dict(states=["DNIPRO_ROOT_ACCEPTED","DNIPRO_CHILD_RECTANGLE_ACCEPTED","DNIPRO_PHYSICAL_ORDINAL_EMITTED"],
        mode="HOST_PERTURBATION",results=trace,original_controls=controls))
    put("NEGATIVE_TESTS",neg)
    put("TEST_RESULTS",dict(status="OEM_SH4_DNIPRO_PARCEL_FOUND",oem_replays_passed=counts,negative_checks=list(neg),
        rom_sha256=sha(rom),oem_data_sets=report,no_mp0_created=True))
if __name__=="__main__":main()
