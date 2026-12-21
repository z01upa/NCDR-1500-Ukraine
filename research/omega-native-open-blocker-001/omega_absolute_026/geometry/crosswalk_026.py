"""Targeted, no-coordinate-guess historical S5/S7 join to a fresh detached real way."""
import argparse,json,sqlite3,struct,zipfile
from pathlib import Path
from urllib.parse import quote
from native_fields_026 import support,verify,read_fields,hashfile,sha,dump,need
ZIP="a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36"
MP="2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
RD="21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108"
CROSS="1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7"
def transfer(db,fragment,historical_db,zipfile_path,mpfile):
    verify(db,fragment);m=json.loads((Path(fragment)/"BUILD.json").read_bytes())
    fields=read_fields(fragment);way=m["way_id"]
    # Authenticate the historical E7 sequence/name from the separately pinned O25 complete H26 geometry.
    hpin=support("historical")["h26"]["runs"][0]["sqlite_sha256"]
    need(hashfile(historical_db)==hpin and hashfile(zipfile_path)==ZIP and hashfile(mpfile)==MP,"wrong historical input")
    def onedb(f):
        need(not any(Path(str(f)+s).exists() for s in ("-wal","-journal")),"unsealed index")
        c=sqlite3.connect("file:"+quote(str(Path(f).resolve()),safe="/")+"?mode=ro&immutable=1",uri=True)
        try:
            info=c.execute("select name,tags from ways where id=?",(way,)).fetchone()
            need(info,"no matching way in both generations")
            return info,list(c.execute("select ordinal,key,a,b,ax,ay,bx,by from segments where way_id=? order by ordinal",(way,)))
        finally:c.close()
    ow,og=onedb(historical_db);nw,ng=onedb(db)
    need(og==ng and ow[0]==nw[0]==m["name"] and len(ng)==len(fields["edges"]),"same typed whole-way E7 geometry and display name not proven")
    with zipfile.ZipFile(zipfile_path) as z:
        cross=z.read("FINAL-CROSSWALK.private.json");rd=z.read("disabled/DUAL.NON_DRIVABLE.rdlogical")
    need(sha(cross)==CROSS and sha(rd)==RD,"wrong historical crosswalk/RD bytes")
    hist={r[1]:r for r in json.loads(cross)["records"] if r[0]==way}
    need(set(hist)==set(range(len(og))),"not every source occurrence has a unique H26 physical proof")
    payload=Path(mpfile).read_bytes();orig=support("h26");pages={};actual=[]
    for i,(a,z,L) in enumerate(fields["edges"]):
        r=m["edges"][i];w,old_i,n1,n2,forward,firsthead,lasthead,copies=hist[i]
        need((w,old_i,n1,n2)==(way,i,r["a"],r["b"]) and forward==(n1<n2),"H26 named road topology is not same typed directed occurrence")
        aps=[];rd_ids=set()
        for page,s5,*ends in copies:
            if page not in pages:
                *box,ofs,raw,stored=struct.unpack_from("<iiiiIHH",payload,114+24*page)
                p=orig.parse_parcel(orig.decode_stream(payload[ofs:ofs+stored],raw),(ofs,raw,stored),tuple(box),2976)
                names={s5_:s7 for s7,s5_ in enumerate(p.names)}
                pages[page]=(p,names)
            p,names=pages[page];e=p.edges[s5]
            need(e.ends==tuple((f,j) for f,j in ends),"old physical ends do not match historic witness")
            pts=[(p.foreign if f else p.positions)[j] for f,j in e.ends]
            if not forward:pts.reverse()
            need(pts==[fields["points"][a],fields["points"][z]] and e.length==L,"historic decoded geometry/length does not match new fragment")
            need(s5 in p.names,"old S7 has no RD owner for a selected source occurrence")
            rd_ids.add(p.names[s5]);aps.append(dict(parcel=page,s5=s5,s7=names[s5],rd=p.names[s5]))
        need(aps and len(rd_ids)==1,"missing or conflicting cross-copy name owners")
        actual.append(dict(slot=i,key=r["key"],a=n1,b=n2,copies=aps))
    return dict(schema="omega026-exact-real-S5-S7-crosswalk/v1",status="LAB_NON_DRIVABLE_TYPED_FIELD_CONCORDANCE",
        build_sha256=hashfile(Path(fragment)/"BUILD.json"),source_sha256=m["source_sha256"],geometry_sha256=m["geometry_sha256"],
        old_geometry_sha256=hpin,way_id=way,crosswalk_sha256=CROSS,h26_rd_sha256=RD,h26_mp0_sha256=MP,
        complete_same_way_E7=True,same_display_name=True,all_way_tags_unchanged=json.loads(ow[1])==json.loads(nw[1]),
        native_permissions=0,S8_emitted=False,old_routes_or_masks_copied=False,rows=actual)
if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    for k in ("db","fragment","historical_db","archive","mp0","output"):ap.add_argument(k,type=Path)
    a=ap.parse_args()
    try:
        result=transfer(a.db,a.fragment,a.historical_db,a.archive,a.mp0);raw=dump(result)
        with a.output.open("xb") as f:f.write(raw)
        print(json.dumps({**{k:v for k,v in result.items() if k!="rows"},"matched":len(result["rows"]),
            "physical_rows":sum(len(r["copies"]) for r in result["rows"]),"rd_owners":sorted({c["rd"] for r in result["rows"] for c in r["copies"]}),
            "private_crosswalk_sha256":sha(raw)},sort_keys=True))
    except (ValueError,KeyError,OSError) as e:ap.exit(2,"HELD: "+str(e)+"\n")
