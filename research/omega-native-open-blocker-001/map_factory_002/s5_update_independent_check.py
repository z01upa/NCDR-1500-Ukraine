#!/usr/bin/env python3
"""Read-only cross-agent audit of a disabled S5+10 rewrite, never a producer.

The default path requires the canonical H26 graph, exact OSM, and exact final
crosswalk. --writer-synthetic-control only accepts the known authored test
assets. It cannot prove a real H26 or enable the output.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
from struct import pack_into

import h26_geometry_classifier as classify

SYNTHETIC = {
    "mp0": "c58f0aadd059348049ab8040b0333fe8b8ea7a4b90780d56d20b742dd47e80ac",
    "source": "3363a7821052e2a539f8617ec2a029f01cb3744169ebca467a458ed4541833c0",
    "crosswalk": "9096b42d96c367d8a87bae5e1ee75df59b5f0e78aba6bf0a4387fba09f43bae5",
    "crosswalk_records": "b5d0f135659fa5a7926f46f05c9b662eb6e09b0d7051399a719ccae7f7afa47f",
}
SYNTHETIC_OUTPUT = "38173def964133f438ff33eeb216576af5583917bdd7b17794362a5702fd1a68"


def physical_order(blob):
    n=classify.le32(blob,86)
    row=classify.CATALOG
    x=list(row.iter_unpack(blob[114:114+n*row.size]))
    return [i for i,_ in sorted(enumerate(x),key=lambda q:q[1][4])]


def audit(before, after, source, crosswalk, *, synthetic=False):
    c=classify
    need=c.need
    pins = SYNTHETIC if synthetic else c.H26
    if synthetic:
        need(c.sha(after)==SYNTHETIC_OUTPUT, "wrong fixed writer synthetic output")
    old_meta=c.classify(before,source=source,crosswalk=crosswalk,
                        profile="SYNTHETIC_UNIT_TEST" if synthetic else "H26_PINNED",pins=pins)
    prior, next_=c.read_mp0(before),c.read_mp0(after)
    need(len(prior)==len(next_) and before[:90]==after[:90] and before[94:114]==after[94:114],
         "unapproved header or parcel domain edit")
    tail=114+28*len(next_)
    need(c.le32(after,90) == (len(after)-tail if c.le32(before,90) else 0),
         "changed unresolved +90 marker or invalid physical extent")
    need(physical_order(before)==physical_order(after), "physical parcel stream order drift")
    overwritten=[]
    tiers=Counter()
    for p, (old,new) in enumerate(zip(prior,next_,strict=True)):
        need(old.box==new.box and len(old.edges)==len(new.edges) and
             old.logical_bytes==new.logical_bytes, "logical catalogue drift")
        revert=bytearray(new.raw)
        s5_at=c.le16(old.raw,20)
        for k,(a,b) in enumerate(zip(old.edges,new.edges,strict=True)):
            w,_,tier=c.candidate(a)
            need(a.word==1 and w is not None and w>=2 and b.word==w,
                 "new S5 disagrees with independent Decimal candidate, or old is not a placeholder")
            pack_into("<I",revert,s5_at+c.EDGE.size*k+10,a.word)
            overwritten.append([p,k,w])
            tiers[tier]+=1
        need(bytes(revert)==old.raw, "decoded bytes outside fixed S5+10 fields differ")
    digest=c.sha(c.compact(overwritten))
    need(digest==old_meta["rounded_candidate_values"]["candidate_physical_keys_and_words_sha256"] and
         len(overwritten)==old_meta["counts"]["physical_s5"], "candidate digest or true coverage mismatch")
    if synthetic:
        need([r[2] for r in overwritten]==[3,65,65,3,2] and physical_order(after)==[2,0,1],
             "reader typed or physical-order drift on synthetic control")
    return {
        "schema":"map-factory-002-independent-s5-rewrite-readback-v1",
        "scope":"WRITER_SYNTHETIC_ONLY" if synthetic else "EXACT_H26_REWRITE_READBACK",
        "h26_input_verified":not synthetic,"h26_source_crosswalk_verified":not synthetic,
        "release":"NO_GO", "installable":False, "native_accepted":False,
        "dependent_resource_reissue_verified":False, "road_test_or_live_provider":False,
        "input_sha256":c.sha(before), "output_sha256":c.sha(after),
        "source_sha256":c.sha(source), "crosswalk_sha256":c.sha(crosswalk),
        "readback_words":len(overwritten), "readback_candidate_sha256":digest,
        "logical_occurrences":old_meta["source_crosswalk"]["logical_s5"],
        "reciprocal_pairs":old_meta["source_crosswalk"]["reciprocal_pairs"],
        "physical_s7":old_meta["counts"]["physical_s7"],
        "physical_provenance_tiers":dict(sorted(tiers.items())),
        "mp0_plus64_preserved":True,
        "physical_stream_order_preserved":True,
        "no_decoded_byte_changes_outside_s5_length":True,
        "max_raw":max(g.logical_bytes for g in next_),
        "max_stored":max(g.stored_bytes for g in next_),
        "min_raw_headroom":min(65535-g.logical_bytes for g in next_),
        "synthetic_words":[row[2] for row in overwritten] if synthetic else None,
    }


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("before","after","source","crosswalk"):
        p.add_argument(arg,type=Path)
    p.add_argument("--writer-synthetic-control",action="store_true")
    a=p.parse_args()
    try:
        data=[getattr(a,arg).read_bytes() for arg in ("before","after","source","crosswalk")]
        out=audit(*data,synthetic=a.writer_synthetic_control)
        print(json.dumps(out,indent=2,sort_keys=True))
    except (ValueError, OSError, KeyError, TypeError, SyntaxError) as exc:
        p.exit(2,"BLOCKED: "+str(exc)+"\n")

