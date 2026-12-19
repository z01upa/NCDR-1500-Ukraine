"""Detached geometry-only author control. No FEA resource, style or register operation."""
from argparse import ArgumentParser
from hashlib import file_digest
import json
from pathlib import Path
import struct
import sys
from zipfile import ZipFile

from atlas_fea_paths_mf5 import BASE, STAGES, load, sha, stock_xy
from fea_vector_mf5 import encode_parts, need, runs

ZIP_SHA = '65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039'
MP0_SHA = '2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f'
RD_SHA = '21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108'
PATHS = ("H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab","DUAL.NON_DRIVABLE.rdlogical")
READBACK_PATH = "map_factory_002/h26_metric_readback.py"
READBACK_SHA = "af03b278333fe65f4ec8d5b293e950205f21cbde8036b2dede922ce299d9a80d"
PAIRS = (("Kharkiv",0,80,24,1106),("Pisochyn",1,64,0x417,2877))


def prepare(repo, archive):
    stages=repo/STAGES
    f=stages/READBACK_PATH
    need(sha(f.read_bytes())==READBACK_SHA,"wrong independent graph reader")
    sys.path.insert(0,str(f.parent))
    from h26_metric_readback import parse_mp0
    with archive.open("rb") as inp:
        need(file_digest(inp,"sha256").hexdigest()==ZIP_SHA,"wrong frozen MF002 archive")
        inp.seek(0)
        with ZipFile(inp) as z:
            keys=["H26-METRIC.NON_DRIVABLE/disabled/"+x for x in PATHS]
            need(all(z.namelist().count(k)==1 for k in keys),"ambiguous frozen member")
            mp0,rd=(z.read(k) for k in keys)
    need(sha(mp0)==MP0_SHA and sha(rd)==RD_SHA,"MF002 resource changed")
    need(len(rd)==94+60*2976,"wrong exact RD extent")
    graph=parse_mp0(mp0,2976)

    def coordinates(p, i):
        edge=p.edges[i]
        need(not edge.flags&0x8000, "S10 not part of this source-point control")
        return tuple((p.foreign if foreign else p.positions)[j] for foreign,j in edge.ends)
    def rd_city(i): return struct.unpack_from("<I",rd,94+60*i)[0]

    for name,city,pn,first,known_rid in PAIRS:
        parcel=graph.parcels[pn]
        f=coordinates(parcel,first)
        need(parcel.names[first]==known_rid and rd_city(known_rid)==city, "wrong original author witness")
        # Never claim these two independently selected display strokes
        # represent a topology, a valid intersection or a driving maneuver.
        for next_i,rid in sorted(parcel.names.items()):
            if rid==known_rid or rd_city(rid)!=city:
                continue
            second=coordinates(parcel,next_i)
            if len(set(f+second))!=4:
                continue
            try:
                correct=encode_parts((f,second))
                deliberately_bad=encode_parts((f+second,))
            except ValueError:
                continue
            yield name,(pn,first,next_i),[known_rid,rid],(f,second),correct,deliberately_bad
            break
        else:
            raise ValueError("did not find an independent same-city named vector witness")


def run(repo,modules,transaction):
    m3,*_=load(repo)
    vm,_=m3.runtime(repo,modules)
    cases={}
    for name,keys,rids,parts,good,bad in prepare(repo,transaction):
        xy,a=stock_xy(vm,good,5)
        xybad,b=stock_xy(vm,bad,4)
        need(runs(xy)==parts and runs(xybad)==(parts[0]+parts[1],), "author positive/false link discriminator")
        cases[name]=dict(parcel=keys[0],local_S5_ordinals=list(keys[1:]),RD_ordinals=rids,
            native_correct_run_counts=[len(p) for p in runs(xy)],stock_correct=a,
            old_implicit_connect_run_counts=[len(p) for p in runs(xybad)],stock_unseparated_negative=b,
            authored_geometry_sha256=sha(good),unseparated_geometry_sha256=sha(bad), exact_mp0_coordinates=True,
            inference="Coordinates preserved. Two separated display runs do not create a new road link.",
            fea_record_or_resource_written=False)
    return dict(schema="mf005-author-prior-graph-detached-FEA-wire-v1",base_commit=BASE,release="NO_GO",
          active_provider=False,full_fea_written=False, frame_observed=False,
          source_mp0_sha256=MP0_SHA, source_rd_sha256=RD_SHA,archive_sha256=ZIP_SHA,cases=cases)


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    for a in ("repo","modules","transaction"):
        p.add_argument(a,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),indent=2,sort_keys=True))
