#!/usr/bin/env python3
"""Real archived data and dated source history through v1.3; no original media."""
from concurrent.futures import ThreadPoolExecutor
import argparse, hashlib, json, os, subprocess,sys
from pathlib import Path
import map_factory_022 as m

def run(base,history,out,profiles=None,hist=None):
    out=Path(out);out.mkdir(parents=False,exist_ok=False,mode=0o700)
    f=m.Factory(base);t=f.lab
    rep=m.module("replay_source_022",m.HERE.parent/"road")
    x=(f.base/rep.KPATH).read_bytes()
    def inputfile(tag,raw,manifest):
        folder=out/tag
        folder.mkdir(mode=0o700)
        a=folder/"source.osm";b=folder/"manifest.json"
        a.write_bytes(raw);b.write_bytes(t.encode(manifest));return a,b
    def call(task,*args,rc=0,seed=113):
        argv=[sys.executable,"-B",str(Path(m.__file__).resolve()),"--base21",str(f.base),task,*map(str,args)]
        r=subprocess.run(argv,capture_output=True,timeout=240,env={**os.environ,"PYTHONHASHSEED":str(seed)})
        if r.returncode!=rc: raise ValueError(f"{task}={r.returncode} expected={rc}: {r.stderr.decode()}")
        return t.parse(r.stdout) if r.stdout else {"error":r.stderr.decode().strip()}
    def build(store,files,*,prior=None,**q):
        now=["--xml",files[0],"--manifest",files[1]]
        if prior:now+=["--prior-xml",prior[0],"--prior-manifest",prior[1]]
        return call("source-build","--store",store,*now,**q)
    def inv(folder):
        return {p.relative_to(folder).as_posix():t.sha(p.read_bytes()) for p in sorted(folder.rglob("*")) if p.is_file()}
    manifest={"sha256":rep.KPIN,"source_uri":f"https://github.com/z01upa/NCDR-1500-Ukraine/blob/{m.BASE}/{rep.KPATH}",
              "snapshot_utc":None,"coverage":"geometry-only"}
    source=inputfile("archive",x,manifest)
    stores=[out/f"independent-{seed}.SOURCE.NON_DRIVABLE" for seed in (113,809)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        a,b=[j.result() for j in [pool.submit(build,s,source,seed=h) for s,h in zip(stores,(113,809))]]
    k=a["generation"];assert k==b["generation"]
    left=stores[0]/"generations"/k; right=stores[1]/"generations"/k
    emitted=inv(left);assert emitted==inv(right)
    proof=call("source-verify","--store",stores[0])["result"]
    assert proof["objects"]=={"node":398,"way":77} and proof["neutral_segments"]==407
    assert proof["routable_edges_emitted"]==proof["real_s8_emitted"]==0 and not proof["release"]
    assert build(stores[0],source)["built"]==[]
    assert call("release-guard",rc=3)["gates_promoted"]==[]
    negative=[]
    corrupt=inputfile("bad-digest",x+b"\n",manifest)
    assert "mismatch" in build(stores[0],corrupt,rc=2)["error"]
    assert call("source-verify","--store",stores[0])["generation"]==k
    negative.append("bad_digest_keeps_generation")
    if history is not None:
        oldhist=rep.history(history)
        selections=[(date,rep.materialize(oldhist,date)) for date in rep.TIMES]
    else:
        helper=m.module("replay_history_cache_022",m.HERE.parent/"road")
        cache=t.parse((m.HERE.parent/"road/OSM-HISTORY-CACHE-022.json").read_bytes())
        selections=list(helper.iter_slices(f.base,cache))
    assert [date for date,raw in selections]==list(rep.TIMES)
    clips=[]
    for j,(date,raw) in enumerate(selections):
        clips.append(inputfile(f"dated-{j}",raw,dict(sha256=t.sha(raw),source_uri=rep.URL+"way/117851472/history",
                                snapshot_utc=date,coverage="object-history-slice")))
    before=inv(stores[0])
    assert "free-space" in call("source-build","--store",stores[0],"--xml",clips[1][0],"--manifest",clips[1][1],
                       "--prior-xml",clips[0][0],"--prior-manifest",clips[0][1],"--reserve-bytes",1<<62,rc=2)["error"]
    assert inv(stores[0])==before
    negative.append("reserve_refused_before_publication")
    assert "cannot prune current" in call("source-prune","--store",stores[0],"--generation",k,"--apply",rc=2)["error"]
    negative.append("cannot_prune_current")
    assert "dedicated" in build(out/"bad.iso",source,rc=2)["error"] and not (out/"bad.iso").exists()
    negative.append("cannot_create_media")
    js=[];prior_id=k
    for i in (1,2):
        r=build(stores[0],clips[i],prior=clips[i-1])
        gen=r["generation"];p=stores[0]/"generations"/gen/"stages"
        delta=t.parse((p/"source-delta"/"DELTA.json").read_bytes())["diff"]
        assert list(delta["changed"])==["way/117851472"] and r["previous_generation"]==prior_id
        assert call("source-verify","--store",stores[0])["result"]["previous_snapshot_compared"]
        rec=delta["changed"]["way/117851472"]
        assert rec["changed_tags"]==[("maxheight","surface")[i-1]]
        js.append(dict(generation=gen,from_version=rec["old_version"],to_version=rec["new_version"],
                       changed_tags=rec["changed_tags"],reused=r["reused"],physical_map_created=False)); prior_id=gen
    # Holding the current source fixed, only the comparison input is changed.
    alt=build(stores[0],clips[2],prior=clips[0])
    assert set(alt["built"])=={"source-capture","source-delta","source-readiness"}
    assert set(alt["reused"])=={"source-model","source-addresses","oem-readiness"}
    # Real source history vs reduced legacy extract is a completeness test, not an edit of the archive.
    counter=build(stores[0],clips[2],prior=source)
    delta=t.parse((stores[0]/"generations"/counter["generation"]/"stages/source-delta/DELTA.json").read_bytes())["diff"]
    assert delta["same_version_different_content"]==["way/117851472"]
    assert delta["changed"]["way/117851472"]["changed_tags"]==["maxheight","surface","tunnel"]
    # Corrupt an INACTIVE stage under this fresh scratch store only.
    stale=stores[0]/"generations"/counter["generation"]/"stages/source-delta/DELTA.json"
    assert build(stores[0],source)["generation"]==k
    stale.write_bytes(stale.read_bytes()+b"test-damage")
    assert build(stores[0],clips[2],prior=source,rc=2)["error"]
    repaired=call("source-repair-cache","--store",stores[0],"--apply")
    assert repaired["invalid_references"]>0 and not repaired["active_changed"] and stale.read_bytes().endswith(b"test-damage")
    assert call("source-verify","--store",stores[0])["generation"]==k
    negative+=["corrupt_inactive_cache_refused","repair_index_only_active_preserved"]
    race=out/"concurrent.SOURCE.NON_DRIVABLE"
    with ThreadPoolExecutor(max_workers=2) as pool:
        twins=[j.result() for j in [pool.submit(build,race,source,seed=seed) for seed in (307,907)]]
    assert {r["generation"] for r in twins}=={k} and sorted(len(r["built"]) for r in twins)==[0,len(a["built"])]
    negative.append("concurrent_one_publication")
    # A real child exit leaves journal+staging; exact prior generation must remain active.
    child="""import sys,os
from pathlib import Path
import map_factory_022 as m
f=m.Factory(sys.argv[1])
def fault(phase):
    if phase=='before-member-write': os._exit(73)
f.build(Path(sys.argv[2]),f.archive(*(Path(x).read_bytes() for x in sys.argv[3:5])),fault=fault)
"""
    r=subprocess.run([sys.executable,"-B","-c",child,str(base),str(race),*map(str,clips[0])],
                     env={**os.environ,"PYTHONPATH":str(m.HERE)},timeout=90)
    assert r.returncode==73 and call("source-verify","--store",race)["generation"]==k
    dry=call("source-recover","--store",race);done=call("source-recover","--store",race,"--apply")
    assert len(dry["owned"])==len(done["owned"])==1 and not list((race/"staging").iterdir())
    after=build(race,clips[0]);assert call("source-verify","--store",race)["generation"]==after["generation"]!=k
    negative.append("interrupted_write_keeps_prior_resumes_after_owned_cleanup")
    choices={}
    if profiles:
        for n in (12,32,64,96):
            pp=Path(profiles)/f"scale-{n}-103.NON_DRIVABLE"
            choices[str(n)]={}
            for reverse in (False,True):
                r=call("route-choices","--hist",hist,"--store",pp,*(["--reverse"] if reverse else []))
                choices[str(n)]["reverse" if reverse else "forward"]=r["editions"]
                assert not r["native_route_calculation"] and not r["live_atlas"]
    return dict(schema="omega022-integrated-source-replay-v1",status=m.NO_GO,
                independent_seeds=[113,809],archive_generation=k,identical_files=len(emitted),
                identical_bytes=sum((left/f).stat().st_size for f in emitted),source_readiness=proof,
                stage_artifact_sha256=emitted,source_edits=js,
                previous_only_change=dict(built=alt["built"],reused=alt["reused"]),
                real_equal_version_metadata_missing=delta["changed"]["way/117851472"]["changed_tags"],
                controlled_refusals_and_recovery=negative,stale_index_references=repaired["invalid_references"],
                fictional_exact_edition_route_certificates=choices,new_oem_acceptance=False)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("base21","private-history","out","profiles","hist"):
        p.add_argument("--"+k,type=Path,required=k not in ("private-history","profiles","hist"))
    a=p.parse_args()
    print(json.dumps(run(a.base21,a.private_history,a.out,a.profiles,a.hist),indent=2,sort_keys=True))
