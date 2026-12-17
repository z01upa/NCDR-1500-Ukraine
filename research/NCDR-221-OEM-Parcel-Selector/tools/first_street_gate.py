#!/usr/bin/env python3
"""Fail-closed first-street preflight and actual differential OEM reader control."""
import argparse
from collections import deque
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ncdr_mac import graph, mp0, verifier

EUZ = "73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e"
SH4 = "91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9"
BLOCK = 886


def digest(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for buf in iter(lambda: f.read(1024 * 1024), b""):
            h.update(buf)
    return h.hexdigest()


def baseline(source):
    raw = mp0.raw_block(source, BLOCK)
    g = graph.from_block(raw, BLOCK)
    check = graph.validate(g)
    if not check["valid"]:
        raise ValueError("baseline adjacency inconsistent")
    adj = {}
    for e in g["edges"]:
        adj.setdefault(e["a"], []).append((e["b"],e["id"]))
        adj.setdefault(e["b"], []).append((e["a"],e["id"]))
    todo = deque([("412", [], ["412"])])
    seen = {"412"}
    while todo:
        n, path, nodes = todo.popleft()
        if n == "414":
            break
        for b,e in adj.get(n, ()):
            if b not in seen:
                seen.add(b)
                todo.append((b,path+[int(e)],nodes+[b]))
    else:
        path, nodes = None, None
    records = {n["id"]: n for n in g["nodes"]}
    if "414" in {b for b,e in adj["412"]}:
        raise ValueError("preflight pair already shares a local edge")
    return dict(local_graph=check, nodes={k:records[k] for k in ("412","414")},
                path_nodes=nodes, path_edges=path, path_type="undirected local only; not a driving route",
                candidate_edge_id=len(g["edges"]),
                remaining_slot_words=[int.from_bytes(bytes.fromhex(records[k]["record_hex"])[8:10],"little") for k in ("412","414")])


def replay(module_root, before, after):
    section = module_root / "modules" / "NavigationRem.dll" / "section_0.bin"
    if digest(section) != SH4:
        raise ValueError("unexpected recovered NavigationRem code hash")
    meta = json.loads((section.parent/"module.json").read_text())
    for info in meta["sections"]:
        p = section.parent / ("section_%d.bin" % info["index"])
        if not p.is_file():
            raise ValueError("incomplete recovered OEM module")
    sys.path.insert(0,str(module_root))
    from verify_graph_readers import Machine
    machine = Machine()
    records = {}
    for k, raw in (("original",before),("geometry_control",after)):
        s,c = zip(*struct.iter_unpack("<HH", raw[:44]))
        data = raw[s[5]:s[6]]
        ram, stats = machine.run(0x0304D8A0,data,c[5],16*c[5])
        expected = b"".join(data[i:i+10]+b"\xa5\xa5"+data[i+10:i+14] for i in range(0,len(data),14))
        if expected != ram or stats["memcpy_hooks"] != 0:
            raise ValueError("edge-reader replay did not match independent row projection")
        records[k] = {"edge_rows":c[5],"edge1_length_word":struct.unpack_from("<I",ram,28)[0],
                      "ram_sha256":hashlib.sha256(ram).hexdigest(),"stats":stats}
        if k == "original":
            original_ram = ram
        else:
            changed = [i for i,(a,b) in enumerate(zip(original_ram,ram,strict=True)) if a != b]
    if records["original"]["edge1_length_word"] != 599 or records["geometry_control"]["edge1_length_word"] != 601 or changed != [28]:
        raise ValueError("wrong differential OEM read")
    return dict(scope="isolated Section 5 reader call only; no OEM startup, search or route",
                module_section_sha256=SH4,entry="0x0304D8A0",ram_changed_offsets=changed,records=records,
                verification="OEM_EDGE_READ_VERIFIED_EXISTING_EDGE_CONTROL_ONLY")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--historical-geometry", type=Path, required=True)
    parser.add_argument("--module-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True, help="Fresh local directory outside the original set")
    a=parser.parse_args()
    source=a.source.resolve(strict=True)
    out=a.output_dir.resolve()
    if out == source.parent or out.is_relative_to(source.parent):
        raise ValueError("cannot write inside OEM source directory")
    before=digest(source)
    if before != EUZ:
        raise ValueError("the first street experiment requires the pinned EUZ original")
    orig=mp0.raw_block(source,BLOCK)
    control=baseline(source)
    sys.path.insert(0,str(a.historical_geometry/"writer_v1"))
    sys.path.insert(0,str(a.historical_geometry))
    from writer import prepare_experiment, rebuild_mp0
    from verify_mp0 import verify_mp0
    from decoder import decode_mp0_polylines
    lines=decode_mp0_polylines(orig)
    control["original_path_length_field_sum"] = sum(lines[i]["length_field"] for i in control["path_edges"] or [])
    control["local_evidence_path_geometry_raw"] = [lines[i]["coordinates_integer"] for i in control["path_edges"] or []]
    control["edge_1_geometry_raw"] = lines[1]["coordinates_integer"]
    image,blob,edit=prepare_experiment(source)
    if hashlib.sha256(rebuild_mp0(image)).hexdigest() != EUZ:
        raise ValueError("byte-identical control failed")
    out.mkdir(parents=False, exist_ok=False, mode=0o700)
    geometry=out/"EXISTING_EDGE_GEOMETRY_CONTROL.MP0"
    with geometry.open("xb") as stream:
        stream.write(blob)
    check=verify_mp0(source,geometry)
    if check.get("status") != "PASS":
        raise ValueError("independent geometry-control verifier rejected output")
    modified=mp0.raw_block(geometry,BLOCK)
    changed=graph.validate(graph.from_block(modified,BLOCK))
    if changed != control["local_graph"]:
        raise ValueError("geometry-only control unexpectedly changed topology")
    report={
        "original_sha256":before,"block":BLOCK,
        "target_scope":"Candidate 706 is only a lab chord; actual real street not validated or serialized.",
        "current_target_status":{"STRUCTURAL_VALID":"NOT_TESTED_NO_NEW_EDGE",
            "OEM_EDGE_READ_VERIFIED":"NOT_TESTED_NO_NEW_EDGE","OEM_SEARCH_VERIFIED":"NOT_TESTED",
            "OEM_ROUTE_COMPUTED":"NOT_TESTED","hardware":"HARDWARE_UNVERIFIED"},
        "baseline":control,"byte_identical_repack_control":True,
        "geometry_only_control":{"status":"STRUCTURAL_VALID_EXISTING_EDGE_ONLY","sha256":digest(geometry),
            "independent_full_file_verifier":check,"edit":edit},
        "firmware_control":replay(a.module_root,orig,modified),
        "blocked_write":["node 412/414 degree 3→4 would overwrite unknown nonzero words 518 and 271",
          "edge access, direction, route attributes and required S6–S9/RT changes are not established",
          "no proven link between the new edge and RL/IOF/IL address-search records",
          "laboratory chord is not demonstrated as a lawful real-world connection"],
        "new_street_output_created":False,
    }
    if digest(source)!=before:
        raise ValueError("original changed while testing")
    report["original_unchanged"]=True
    print(json.dumps(report,indent=2,ensure_ascii=False))


if __name__=="__main__":
    main()
