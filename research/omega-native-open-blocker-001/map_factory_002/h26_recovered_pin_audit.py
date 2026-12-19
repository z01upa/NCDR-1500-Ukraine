#!/usr/bin/env python3
"""Read-only, path-redacted equality audit of a recovered frozen H26 predecessor.

This verifier does not initiate any extraction or hashing of the national PBF.
H26 is the immutable NO_GO control, not the new author metric transaction.
"""
from dataclasses import dataclass
import argparse
import hashlib
import json
import os
from pathlib import Path

SOURCE = "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
H26_MP0 = "824ec2a50abba48c3657e8c894bba4d16c3dcb765140dad8b2298c7e0130b642"
H26_CROSS = "1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7"
H26_MANIFEST = "33994208e69d99d127798e7184a386dc0741e56f62c25075288d23e843fede58"

@dataclass(frozen=True)
class Pin:
    key: str
    name: str
    digest: str
    form: str = "file"

PINS = (
    Pin("h26_canonical_osm","DUAL-SOURCE.osm",SOURCE),
    Pin("h22_exact_immutable_predecessor","DUAL-H6.mp0lab","87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0"),
    Pin("h22_build_public_receipt","build/LAB_REVISION.json","f523df2362512bb40686adfcf7ed6eff2b259c3fb34180baa931a5cbdfd946dc"),
    Pin("h22_private_crosswalk","DUAL-CROSSWALK.private.json","b5c33848cc1284677ed8aa92a865cf809724907443210173f219526c00eb822f"),
    Pin("h22_public_crosswalk","DUAL-CROSSWALK.json","d9aeb74abaf47a8138ff3bfff9e63aaf59bf45983b2cd54f3c5539125ca5d1d1"),
    Pin("h22_search_evidence","H22-LOGICAL/DUAL-SEARCH-EVIDENCE.json","ef7472f0de999997bada42689f8368ea8ea720f4a7f4ff94c9d6572e2f71f858"),
    Pin("h23_source_occurrence_payload","DUAL-OCCURRENCES.private.json","9f42c7eb3cacf92c8f5e2cf1fa6ea954ae2bd73dd2055124553287b0f10f8d9a","json_lf"),
    Pin("h23_typed_road_payload","H23-RD-TYPED.private.json","fb8288caf7622014e08b8ddb869cf1961db269fa83353eec3860b603ced0177e","json_lf"),
    Pin("h23_canonical_resource_archive","H23-DISABLED/H23-DUAL-EIGHT.NON_DRIVABLE.zip","b2a0f790a584129b45924071142719696759f57d522876998e97d28d616ddecc"),
    Pin("h23_resource_manifest","H23-DISABLED/H23-MANIFEST.json","3a0045aebd8a8eb48fb398664d1fdacb0cdc39c3d77559409b174f09bad77776"),
    Pin("h26_exact_unchanged_mp0","H26/H26.NON_DRIVABLE.MP0.lab",H26_MP0),
    Pin("h26_exact_crosswalk","H26/FINAL-CROSSWALK.private.json",H26_CROSS),
    Pin("h26_disabled_public_manifest","H26/TRANSACTION.json",H26_MANIFEST),
    Pin("h26_staged_manifest","H26/disabled/H26-LAB-MANIFEST.json",H26_MANIFEST),
    Pin("h26_adaptive_public_proof","H26/ADAPTIVE-PROOF.json","8443fb0c6a7559256ecf018b1175b615e8a11588dface9f638afaac70cf76da1"),
    Pin("h26_integrated_public_proof","H26/INTEGRATED-PROOF.json","8f052e44b657c14e9149902828f698cb3c21c03ee37a2f615802a3d37f08e468"),
    Pin("h26_graph_public_proof","H26/GRAPH-PROOF.json","e05eec68978709fb0d6c43c0362a696c1221c351bf8e329ddf90d41df4532f66"),
    Pin("h26_resources_public_proof","H26/RESOURCE-PROOF.json","06c0bbc63c9ecfcb8d53241479c0e99138340b2c889576c4500f7178ba591435"),
    Pin("h26_rd_coverage_public_proof","H26/RD-SPATIAL-COVERAGE.json","a6c6e92eed5fc901154a8d02bac5190c31b9f7488d5d6321d51b0c29be5f8abd"),
)
THREE = {"h26_canonical_osm","h26_exact_unchanged_mp0","h26_exact_crosswalk"}
RES = {"CL","CT","CTY","FEA","MP0","RD","RL","RT"}

def audit(p, wanted, form="file"):
    block=dict(expected_sha256=wanted,comparison=form)
    if not p.is_file() or p.is_symlink():
        return {**block,"status":"missing_or_not_plain"}
    with p.open("rb") as f:
        if form=="json_lf":
            # Historical commit binds exact payload before the single final LF.
            # Do not parse or disclose the private entity ledger.
            s=f.read()
            if not s.endswith(b"\n") or s.endswith(b"\n\n"):
                return {**block,"status":"wrong_payload_frame","file_bytes":len(s)}
            found=hashlib.sha256(s[:-1]).hexdigest()
            n=len(s)
        else:
            found=hashlib.file_digest(f,"sha256").hexdigest()
            n=os.fstat(f.fileno()).st_size
    return {**block,"observed_compared_sha256":found,"file_bytes":n,
            "status":"exact" if found==wanted else "mismatch"}

def run(d):
    rows={x.key:audit(d/x.name,x.digest,x.form) for x in PINS}
    r={}
    # Read actual resource references only through the immutable public manifest.
    if rows["h26_disabled_public_manifest"]["status"]=="exact":
        m=json.loads((d/"H26/TRANSACTION.json").read_bytes())
        if not (m["physical_files"]==len(RES) and set(m["resources"])==RES
                and m["release"]=="NO_GO" and not m["installable"] and not m["drivable"]
                and not m["native_accepted"] and not m["firmware_modified"]):
            raise ValueError("pinned manifest does not describe disabled H26")
        for k,v in m["resources"].items():
            filename=v["file"]
            if filename!=Path(filename).name or v["bound_to_mp0_sha256"]!=H26_MP0:
                raise ValueError("unexpected resource path or graph pin")
            a=audit(d/"H26/disabled"/filename,v["sha256"])
            a["expected_file_bytes"]=v["bytes"]
            if a["status"]=="exact" and a["expected_file_bytes"]!=a["file_bytes"]:
                a["status"]="size_mismatch"
            r[k]=a
    counts={k:sum(x["status"]=="exact" for x in a.values()) for k,a in
            (("frozen_reference_files_or_payloads",rows),("frozen_reference_resources",r))}
    all_file=counts["frozen_reference_files_or_payloads"]==len(PINS)
    all_res=counts["frozen_reference_resources"]==len(RES)
    return dict(schema="h26-frozen-reference-equality-audit-v1",
                scope="READ_ONLY_HISTORICAL_H26_NOT_NEW_AUTHOR_TRANSACTION",
                upstream_national_pbf_not_rehashed=True, pins=rows, resources=r,
                exact_counts=counts, h26_reference_exact_three=all(rows[k]["status"]=="exact" for k in THREE),
                h26_all_historical_receipts_and_bytes=all_file and all_res,
                user_input_is_substitute=False, h26_or_main_modified=False, release="NO_GO")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("recovered_dir",type=Path)
    args=p.parse_args()
    payload=run(args.recovered_dir)
    print(json.dumps(payload,sort_keys=True,indent=2))
    raise SystemExit(0 if payload["h26_all_historical_receipts_and_bytes"] else 2)

