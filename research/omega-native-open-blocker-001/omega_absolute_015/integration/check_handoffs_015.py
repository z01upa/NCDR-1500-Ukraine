"""Actual held-output query/refusal controls. Fixtures remain .NON_DRIVABLE."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import map_factory_015 as m


def checks(out, original):
    out = m.plain(out)
    r = m.held_report(out)
    m.need(r["profile"] == "campaign", "need a complete freshly executed campaign output")
    w = out / m.PRIVATE

    def invoke(*args, exit=0):
        cp = subprocess.run([sys.executable,"-B",str(m.HERE/"map_factory_015.py"),*map(str,args)],
                            capture_output=True, timeout=90)
        m.need(cp.returncode == exit, "command did not produce expected result: "+str(cp.stderr))
        if exit == 2:
            m.need(not cp.stdout and b"OMEGA 015 HOLD" in cp.stderr, "refused query leaked data")
            return {"exit":2,"why":cp.stderr.decode("utf-8").strip().removeprefix("OMEGA 015 HOLD: ")}
        return m.strict_load(cp.stdout)

    original_read = m.strict_load(m.file_record(w/"original"/m.ORIGINAL,data=True)[1])
    recomputed = m.bind(original, *(m.strict_load((w/k/"exact-stdout.receipt.json").read_bytes())
                                   for k in ("navigation","atlas")))
    m.need(original_read == recomputed, "full original readback differs")
    doc = m.strict_load(m.file_record(w/"author"/m.AUTHORED,data=True)[1])
    road,corner = doc["road_seam"],doc["corner_resource"]
    pages = road["page_sha256"]
    rs = road["seam_pairs"]
    actual, misses = [], {}
    for z in rs:
        for s,t in (("A","B"),("B","A")):
            own,other = z[s],z[t]
            signed = z["ordered_endpoints"][1-own["local_side"]][2]
            base = ("query-binding","--output",out,"--binding","road-seam",
                    "--source-sha256", pages[s],"--target-sha256",pages[t],
                    "--owner",own["edge"],"--side",own["local_side"])
            have = invoke(*base,"--tag",signed)
            m.need(have["source"] == own and have["target"] == other and
                   have["live_provider_resolved"] is False and have["road_permission_proven"] is False,
                   "query did not consume actual correctly typed seam")
            actual.append(have)
            misses[s+z["label"]] = invoke(*base,"--tag",signed+1,exit=2)
    cbase = ("query-binding","--output",out,"--binding","corner-owner",
             "--source-sha256",corner["fictional_graph_sha256"])
    corner_rows = [invoke(*cbase,"--target-sha256",corner["disabled_label_edition_sha256"],"--owner",k)
                   for k in range(4)]
    m.need(corner_rows[0]["directed_rows"][0][0] == 2 and
           all(q[0] != 0 for q in corner_rows[2]["directed_rows"]), "invented reverse IL entry")
    missing = invoke(*cbase,"--target-sha256",m.GRAPH,"--owner",0,exit=2)
    held_as_seam = invoke("query-binding","--output",out,"--binding","road-seam","--source-sha256",m.GRAPH,
                          "--target-sha256",pages["B"],"--owner",1,"--side",0,"--tag",-3,exit=2)
    with tempfile.TemporaryDirectory(prefix=".negative-omega015-",dir=out.parent) as d:
        copy = Path(d)/"edited.NON_DRIVABLE"
        shutil.copytree(out,copy)
        z = copy/m.PRIVATE/"resources"/m.CORNER_DIR/"IOF.NON_DRIVABLE.zip1"
        b = z.read_bytes()
        z.write_bytes(b[:-1]+bytes((b[-1]^1,)))
        modified = invoke("diagnose","--output",copy,exit=2)
    guard = invoke("release-guard",exit=3)
    m.need(guard["release"]==m.NO_GO and guard["installable"] is False, "release guard no longer holds")
    return {"release":m.NO_GO,"recomputed_original_source":recomputed,"corner_queries":corner_rows,
            "exact_typed_seam_queries":actual,"wrong_signed_seam_refusals":misses,
            "foreign_corner_label_edition":missing,"strict_h26_as_fictional_seam":held_as_seam,
            "mutated_physical_zip1_rejected":modified,"release_guard_exit":3}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",required=True,type=Path)
    p.add_argument("--original",required=True,type=Path)
    a=p.parse_args()
    sys.stdout.buffer.write(m.obj_bytes(checks(a.output,a.original)))
