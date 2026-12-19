"""Build and verify the detached OMEGA 008 acceptance snapshot; no media writer."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path


BASE = "547ae45cc486e1aa4175e2dacd371287b5d22064"
OLD_ROOT = Path("research/omega-native-open-blocker-001/omega_absolute_007")
OLD = {
    "old-gates": ("ACCEPTANCE-007.json", "adb10e82faf7ca5206fd0686398f359f817b74d42a19d6b6bf5a997891c54a91"),
    "ddi-alpha": ("subsystem/STOCK-DDI-PIXELS.json", "795561bbb8edfe319a031fcdf24649a50cb10de695f763f7a2efa89e209a3de1"),
    "ddi-fill": ("subsystem/STOCK-DDI-FILL.json", "43bf0806204a1a02c440f8117ba0c7f5fb365d91ba850999fbd9cde687cd69b2"),
    "factory-write": ("integration/FACTORY-007-EXACT-REPLAY.json", "2e6c8de8b3f16684e24b73cd92b0f315ad1614eb75a06690786132140881d81d"),
    "factory-read": ("integration/FACTORY-007-EXACT-READBACK.json", "1f00fc27efe6bd11dce4f857769c76fdee3aa2aaaa1c1bace01ac89179716731"),
    "rom-preflight": ("native-rom/ROM-PROBE-OFFLINE.json", "d0b28b0a539f330dfe0d6595a902f4dc5635c7499982e9f41c89e96ca6f6eb18"),
    "atapi-r2d": ("emulation/ALT-R2D-OPTICAL.json", "af7963d677637e1803b46eb79baaabc822dacc14d10642dde3c480f9c11cc94c"),
    "video-r2d": ("emulation/ALT-R2D-VIDEO.json", "1a24e7e838650580f8e9b080ce5dfc3663ace5b5d108214b27823e60e63c6034"),
    "pdx-holdout": ("address-navigation/PDX-CE-NEGATIVE-CONTROLS.json", "c6618c1de3a5fe19c316fe5861da7499c47f106da60c19e9a476ecdfda9b9ab6"),
    "fea-native-cells": ("graph-atlas/GRAPH-LOD-NATIVE-MF007.json", "c0efc7887e71108ce4a30b63d84849e54216c74282461692b4c7ab318a8e25f0"),
    "tile-replay": ("osm-controls/PBF-KRYVYI-RIH-TILE-READBACK.json", "920a94d609e83d46084297d224c64e8c27d7a2f7940c23df5ca4c533bc1fcbe3"),
    "media-layout": ("ORIGINAL-MEDIA-LAYOUT.json", "7e4795faf5c4087c2683150e2c3e2c28d899cd8379ebbfb71e29b91a79e9f358"),
}
RESOURCES = {
    "MP0": ("D01", "C02"), "FEA": ("D02", "B04", "B05"), "PDX": ("D03", "C01"),
    "RT": ("D03", "C01"), "RD": ("D03", "C01", "C02"), "CTY": ("D03", "A05", "C01"),
    "RL": ("D03", "C01"), "IOF": ("D03", "C02"), "IL": ("D03", "C02"), "CT": ("D03", "C01"),
    "CL": ("D03", "C01"), "ZONE.CFG": ("D04", "A05"),
}
LEVEL = ("laboratory", "component", "system", "physical")
# Minimum evidence is tied to a specific observation, not a ranking that can be substituted.
GATES = {
    "A01": ("Live W32A registration", "system", "True FILESYS CreateAPISet and RegisterAPISet slot 20 in one fresh, unmodified guest."),
    "A02": ("Native ROM file read", "system", "Real handle from that session; first 64 pinned bytes, also EOF, closure and re-open."),
    "A03": ("Native BeNeLux read", "system", "Stock file/provider reads pinned original p80 bytes and returns the exact count; ATAPI sectors alone do not qualify."),
    "A04": ("Original region registration", "system", "Live Data Manager publishes and activates the original region after genuine reads and checks."),
    "A05": ("Native author opening", "system", "Unchanged stock provider opens full author resources and returns their bytes with Kharkiv and Pisochyn identity witnessed; header leaf alone does not qualify."),
    "B01": ("Reproducible graphics primitive", "component", "Unchanged stock graphics leaf makes verified pixel writes with positive and negative controls."),
    "B02": ("Working graphics surface", "component", "Construct, attach, describe, paint, read back and release a working stock-compatible surface; caller-owned rectangles alone are insufficient."),
    "B03": ("Original Atlas frame", "component", "Stock Atlas produces and presents traceable pixels from decoded original map data, not an isolated fill or command buffer."),
    "B04": ("Kharkiv Atlas frame", "component", "Stock Atlas presents frame pixels bound to an exact author Kharkiv graph and geometry source."),
    "B05": ("Pisochyn Atlas frame", "component", "Stock Atlas presents frame pixels bound to an exact author Pisochyn graph and geometry source."),
    "B06": ("Stock CID output", "physical", "Record actual CID output from stock device with the media, run and rendered map linked."),
    "C01": ("Native full address lookup", "component", "Known city, street, and sourced house number returned by the relevant stock lookup chain, not test injection."),
    "C02": ("Address bound to physical edge", "component", "Stock results resolve to exact audited S5 in the same data revision with position and direction verified."),
    "C03": ("Original control route", "component", "Stock RouteCalculation returns an independently verified connected original-graph edge sequence."),
    "C04": ("Author native route", "component", "Stock RouteCalculation returns independently verified author-graph edges between controlled endpoints."),
    "C05": ("Native maneuvers", "component", "Actual maneuver records and directions witnessed against a verified stock route."),
    "C06": ("Voice", "component", "Actual stock prompt selection and audible output tied to that maneuver."),
    "C07": ("Native intercity routing", "component", "Stock verified control itineraries between Kharkiv, Dnipro and Kryvyi Rih; separate from host oracle."),
    "D01": ("Complete author MP0", "laboratory", "Full road, metric, supported address/turn, and regional metadata contracts with independent readback."),
    "D02": ("Complete author FEA", "laboratory", "All required geometry, scales and metadata generated from one pinned graph with independent readback."),
    "D03": ("Complete address system", "laboratory", "Full author address indexing, intersections, current source identity and physical edge references."),
    "D04": ("Coherent 12-resource set", "laboratory", "Twelve authored payloads in a single graph edition, cross-checked without mixing baselines."),
    "D05": ("Deterministic regional compilation", "laboratory", "Two clean builds of one declared regional profile are byte-identical with independent readback."),
    "D06": ("Scalable interregional compilation", "laboratory", "Multiple-city joined full graph, invariant checks, independent readback and reproducible capacity metrics."),
    "D07": ("Universal ISO generator", "laboratory", "Separately approved image generation with a reproducible media contract and independent readback; host lower bound alone does not qualify."),
    "E01": ("Good original media readable", "physical", "Approved stationary read on a stock NCDR 1500 using identifiable, healthy original control media."),
    "E02": ("Author medium readable", "physical", "Separately approved stationary read of an eligible authored candidate on a stock NCDR 1500."),
    "E03": ("Physical author map display", "physical", "Visible author map on the physical CID, with identity tied to the same run."),
    "E04": ("Physical address search", "physical", "Verified full author address result entered and observed on the real unit."),
    "E05": ("Physical route calculation", "physical", "Verify actual route display/result on the real unit in separately approved stationary test."),
    "E06": ("Physical practical navigation", "physical", "Separately approved release and physical acceptance with documented result. Never inferred from stationary test or laboratory output."),
}
CROSSWALK = (
    ("A01",), ("A02",), ("A03",), ("A04",), ("B03",), ("C03",), ("A05",),
    ("A05",), ("B04", "B05"), ("C01",), ("C02",), ("C04",), ("C05", "C06"), ("C07",),
    ("D07",), ("E01", "E02", "E03", "E04", "E05"), ("D01", "D02", "D03", "D04", "D05", "D06", "D07", "E06"),
)
NEARBY = {
    "A01": ("rom-preflight",), "A02": ("rom-preflight",), "A03": ("atapi-r2d",),
    "B02": ("ddi-fill", "video-r2d"), "B03": ("ddi-alpha",), "B04": ("fea-native-cells",),
    "B05": ("fea-native-cells",), "C01": ("pdx-holdout",), "C02": ("pdx-holdout",),
    "D01": ("factory-write",), "D02": ("fea-native-cells",), "D03": ("factory-write", "pdx-holdout"),
    "D04": ("factory-write", "factory-read"), "D06": ("tile-replay",), "D07": ("media-layout",), "E01": ("media-layout",),
}
LOCAL_RESULTS = {
    "B01": ("component", ("ddi-alpha", "ddi-fill"), "Caller-owned RGB565 alpha and rectangle primitives only, inherited from OMEGA 007; not a surface, CID or Atlas frame."),
    "D05": ("laboratory", ("factory-read", "factory-write", "tile-replay"), "Pinned held regional profile and bounded Kryvyi Rih tile; no ISO, universal-city coverage or navigation claim. Inherited from OMEGA 007."),
}
LABELS = {
    "old-gates": ("laboratory", "previous unchanged gate snapshot"),
    "ddi-alpha": ("component", "stock CPU primitive and isolated command-word controls"),
    "ddi-fill": ("component", "stock CPU rectangle with guarded caller-owned destination"),
    "factory-write": ("laboratory", "typed held writer inventory"),
    "factory-read": ("laboratory", "two held regional capsules independently compared"),
    "rom-preflight": ("laboratory", "host ROM-oracle and probe preflight only"),
    "atapi-r2d": ("laboratory", "device-model experiment while guest paused, not Windows CE"),
    "video-r2d": ("laboratory", "synthetic full-machine boot, not a stock map frame"),
    "pdx-holdout": ("laboratory", "structural PDX exception holdout; no stock full address"),
    "fea-native-cells": ("component", "unchanged isolated native geometry/decode and selector controls"),
    "tile-replay": ("laboratory", "disabled partial city tile reproducibility only"),
    "media-layout": ("laboratory", "host read-only media layout analysis, not physical disc or stock CDFS"),
}
ID = re.compile(r"^[A-Z][A-Z0-9]{1,11}-[0-9]{3}$")


def insist(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def serialize(data: dict) -> bytes:
    return (json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse(raw: bytes) -> dict:
    def unique(items):
        result = {}
        for k, v in items:
            insist(k not in result, f"duplicate JSON key: {k}")
            result[k] = v
        return result
    data = json.loads(raw, object_pairs_hook=unique)
    insist(type(data) is dict, "JSON document must be an object")
    return data


def checked_receipts(repo: Path) -> dict:
    """Read exact historical blobs from Git, not ambient modified worktree files."""
    records = {}
    for key, (name, sha) in sorted(OLD.items()):
        p = (OLD_ROOT / name).as_posix()
        result = subprocess.run(["git", "-C", str(repo), "show", f"{BASE}:{p}"],
                                capture_output=True, check=True, timeout=10)
        insist(digest(result.stdout) == sha, f"unexpected historical receipt hash: {name}")
        records[key] = parse(result.stdout)
    return records


def validate_hypotheses(doc: dict) -> list[dict]:
    keys = {"id", "gate_ids", "level", "question", "inputs", "result", "disposition",
            "next_required_input", "evidence_ids"}
    insist(set(doc) == {"schema", "entries"} and doc["schema"] == "omega008-hypotheses-v1",
            "bad hypotheses schema")
    entries = doc["entries"]
    insist(type(entries) is list and 1 <= len(entries) <= 200, "hypotheses must contain 1–200 items")
    ids = set()
    for entry in entries:
        insist(type(entry) is dict and set(entry) == keys, "unexpected hypothesis fields")
        key = entry["id"]
        insist(type(key) is str and ID.fullmatch(key) is not None and key not in ids,
                "invalid or duplicate hypothesis id")
        ids.add(key)
        insist(entry["level"] in LEVEL, f"{key}: wrong evidence level")
        insist(entry["disposition"] in ("refuted", "supported_in_stated_scope", "unresolved"),
                f"{key}: wrong disposition")
        for field in ("question", "result", "next_required_input"):
            v = entry[field]
            insist(type(v) is str and bool(v.strip()) and len(v) <= 2000, f"{key}: invalid {field}")
        for field, allowed in (("evidence_ids", OLD), ("gate_ids", GATES), ("inputs", None)):
            v = entry[field]
            insist(type(v) is list and 1 <= len(v) <= 16
                   and all(type(x) is str and bool(x.strip()) and len(x) <= 300 for x in v)
                   and len(set(v)) == len(v) and (allowed is None or set(v) <= set(allowed)),
                   f"{key}: invalid {field}")
        insist(all(LABELS[x][0] == entry["level"] for x in entry["evidence_ids"]),
                f"{key}: evidence level mismatch")
        # Keep the provenance typed; prose observations cannot upgrade acceptance.
        insist(entry["level"] in ("laboratory", "component"), f"{key}: no approved live evidence catalog")
    return sorted(entries, key=lambda item: item["id"])


def make_ledger(receipts: dict, hypotheses: dict) -> dict:
    gates007 = receipts["old-gates"]
    previous = gates007["gates"]
    insist([r["gate"] for r in previous] == list(range(1, 18))
           and all(r["status"] == "not_confirmed" for r in previous)
           and gates007["confirmed"] == 0, "unexpected historical ledger state")
    alpha, fill = receipts["ddi-alpha"], receipts["ddi-fill"]
    alpha_cases = alpha["alpha_tests"]
    alpha_pixels = sum(row["pixels_changed"] for row in alpha_cases)
    valid_fill = [v for v in fill["cases"].values() if v.get("changed_pixels", 0) > 0]
    fill_pixels = sum(v["changed_pixels"] for v in valid_fill)
    insist(alpha["evidence"]["real_stock_cpu_pixel_writes"] is True
           and alpha["evidence"]["native_atlas_frame"] is False
           and len(alpha_cases) == 26 and alpha_pixels == 584
           and all(v["completed_stock_leaf"] is True and v["bytes_match_independent_reference"] is True
                   and v["unchanged_pixel_guards"] is True for v in alpha_cases)
           and all(v["pixel_writes"] == 0 for v in alpha["alpha_selector_negatives"].values())
           and len(valid_fill) == 3 and fill_pixels == 96
           and all(v["guard_bytes_unchanged"] is True and v["bytes_before"] != v["bytes_after"]
                   and v["caller_buffer_only"] is True for v in valid_fill)
           and fill["real_ddraw_surface"] is False, "primitive scoped controls failed")
    read, write, tile = (receipts[k] for k in ("factory-read", "factory-write", "tile-replay"))
    insist(read["ledger_sha256"] == OLD["factory-write"][1]
           and read["both_output_trees_compared"] is True
           and read["independent_reader_imported_writer"] is False
           and read["capsule_artifacts_checked"] == 16
           and read["roles_reconciled"] == 12
           and read["native_acceptance_claim"] is False
           and tile["two_distinct_clean_builds_byte_identical"] is True
           and tile["verification"]["metric_readback"]["independent_readback"] is True
           and not tile["installable"], "deterministic regional profile controls failed")
    protect = write["safety"]
    insist(protect["release"] == "NO_GO" and protect["blocker_001"] == "OPEN"
           and all(protect[k] is False for k in (
               "installable", "drivable", "iso_created", "iso_writer_available",
               "native_acceptance_observed", "firmware_modified", "oem_identifier_written")),
           "upstream held resource safety invariant changed")
    old_roles = write["typed_resources"]
    insist(set(old_roles) == set(RESOURCES) and sum(r["held_binary_present"] for r in old_roles.values()) == 8
           and all(r["native_acceptance"] is False for r in old_roles.values()), "unexpected 12-resource matrix")
    resource_matrix = {}
    for key, related in sorted(RESOURCES.items()):
        row = old_roles[key]
        resource_matrix[key] = {
            "payload_state": "held_lab" if row["held_binary_present"] else (
                "bounded_fragment_only" if key == "PDX" else "missing"),
            "held_artifact": row["artifact"],
            "held_blocker": row["blocked_at"],
            "separated_evidence": row["separated_evidence"],
            "related_gates_not_inferred": sorted(set(related + ("D04",))),
            "native_accepted": False,
            "source_receipt": "factory-write",
        }

    gates = {}
    for key, (title, level, required) in GATES.items():
        granted = LOCAL_RESULTS.get(key)
        gates[key] = dict(title=title, required_observation=required, evidence_level=level,
                          status="passed_scoped" if granted else "not_confirmed",
                          scoped_evidence_ids=list(granted[1]) if granted else [],
                          nearby_nonqualifying_evidence_ids=list(NEARBY.get(key, ())),
                          scope=granted[2] if granted else None)
        insist(not granted or (granted[0] == level and all(LABELS[k][0] == level for k in granted[1])),
                f"{key}: cross-level result prohibited")
    historical = [{
        "former_gate": row["gate"], "former_name": row["name"], "former_status": row["status"],
        "former_prerequisites": row["unconfirmed_prerequisites"],
        "former_required_observation": row["required_observation"], "related_new_gates": list(mapped),
        "not_a_promotion_rule": True,
    } for row, mapped in zip(previous, CROSSWALK, strict=True)]
    return {
        "schema": "omega008-detached-acceptance-v1",
        "base_commit": BASE,
        "status": "BLOCKER 001 / NO_GO",
        "gate_total": len(gates), "passed_scoped": sorted(LOCAL_RESULTS),
        "full_release_gates_confirmed": 0,
        "native_system_gates_confirmed": 0, "physical_gates_confirmed": 0,
        "gate_group_sizes": {group: sum(k.startswith(group) for k in gates) for group in "ABCDE"},
        "levels": list(LEVEL),
        "media_guard": {
            "writes_media": False, "builds_iso": False, "drivable": False, "installable": False,
            "authorization_from_ledger": False, "release_profiles_enabled": [],
        },
        "gates": gates, "historical_crosswalk": historical,
        "historical_gates_confirmed": gates007["confirmed"],
        "resources": resource_matrix,
        "input_receipts": {
            k: {"path_at_base": (OLD_ROOT / v[0]).as_posix(), "sha256": v[1],
                "level": LABELS[k][0], "scope": LABELS[k][1]} for k, v in sorted(OLD.items())
        },
        "historical_scoped_metrics": {
            "B01": {"alpha_case_count": len(alpha_cases), "alpha_changed_pixels": alpha_pixels,
                    "fill_changed_pixels": fill_pixels, "all_changed_pixels": alpha_pixels + fill_pixels},
            "D05": {"bounded_tile_logical_edges": tile["verification"]["metric_readback"]["logical_edges"],
                    "compared_regional_capsule_artifacts": read["capsule_artifacts_checked"]},
        },
        "hypotheses": validate_hypotheses(hypotheses),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("snapshot", "verify", "release-guard"))
    parser.add_argument("--repo", required=True, type=Path, help="Git repository containing the pinned 007 commit")
    parser.add_argument("--hypotheses", type=Path, default=Path(__file__).with_name("HYPOTHESES-008.json"))
    parser.add_argument("--ledger", type=Path, help="snapshot to compare against a freshly reconstructed ledger")
    args = parser.parse_args(argv)
    try:
        snapshot = make_ledger(checked_receipts(args.repo), parse(args.hypotheses.read_bytes()))
        raw = serialize(snapshot)
        if args.command == "snapshot":
            insist(args.ledger is None, "--ledger is not used for snapshot")
            sys.stdout.buffer.write(raw)
            return 0
        insist(args.ledger is not None, "--ledger is required")
        insist(args.ledger.read_bytes() == raw, "ledger differs from the pinned, re-derived snapshot")
        if args.command == "release-guard":
            print("BLOCKER 001 / NO_GO: no authorized acceptance profile; no ISO or media written.",
                  file=sys.stderr)
            return 3
        print(f"Verified {len(snapshot['gates'])} gates and {len(snapshot['resources'])} roles; sha256={digest(raw)}")
        return 0
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as exc:
        # Do not render foreign git stdout/stderr in the result.
        print(f"Acceptance snapshot rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
