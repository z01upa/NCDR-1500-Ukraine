"""Scope detached receipts without treating file hashes as live attestations."""
from pathlib import Path

import factory007_contract as c


# Only a reviewed source document is admitted. This table is a code review
# boundary; data/configuration cannot introduce a new evidence class or pin.
APPROVED = {
    "stock-ddi-cpu-observation": {
        "sha256":"795561bbb8edfe319a031fcdf24649a50cb10de695f763f7a2efa89e209a3de1",
        "schema":"mf7-stock-ddi-raster-and-q2-append-v1", "role":"FEA",
        "scope":"STOCK_CPU_WRITES_TO_CALLER_BUFFER_ONLY_NOT_ATLAS",
        "require":{"base_commit":c.BASE, "evidence.real_stock_cpu_pixel_writes":True,
                   "evidence.own_caller_buffer":True, "evidence.authentic_gdi_surface":False,
                   "evidence.live_ce":False, "evidence.native_atlas_frame":False,
                   "evidence.actual_q2_submit":False},
    },
    "stock-q2-command-observation": {
        "sha256":"60876853683496347b1e90f64c832f4d29eb76641b1aa5b90272ecb82db23e1d",
        "schema":"mf7-atlas-shape-to-original-q2-commands-v1", "role":"FEA",
        "scope":"EXACT_ORIGINAL_AND_DETACHED_FEA_COMMAND_BYTES_ONLY_NO_Q2_PIXELS",
        "require":{"base_commit":c.BASE,"proof.native_host_caller_buffer_writes":True,
                   "proof.actual_ddraw_object":False,"proof.native_command_submit":False,
                   "proof.real_pixels_on_Q2_path":False,"proof.real_atlas_frame":False,
                   "cases.Kharkiv.source_mf002_mp0_sha256":"2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f",
                   "cases.Pisochyn.source_mf002_mp0_sha256":"2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"},
    },
    "typed-graph-lod-candidate": {
        "sha256":"e6e454bdd0ad7a72c6b00080992e22c55027b4ac442a3ac2dd0bcb1288d1b412",
        "schema":"omega007-integrated-pinned-graph-and-typed-lod-v1",
        "verdict_key":"status","role":"FEA","scope":"SEPARATE_AUTHOR_LOD_CANDIDATE_BOUND_TO_HELD_MP0_NOT_STAGED_HERE",
        "require":{"source_release":c.BASE,"detailed_l0_uses_same_full_mp0_graph":True,
                   "live_provider_or_frame":False,"iso_created":False,"any_navigation_permission":False,
                   "mp0_authored_token_written":False,"immutable_binding.frozen_rd_and_s7_unchanged":True,
                   "immutable_binding.immutable_counts.physical_s5":116090,
                   "immutable_binding.immutable_counts.physical_s7":44204},
        "bind":{"immutable_binding.unchanged_candidate_sha256":"mp0_sha256",
                "source_osm_sha256":"source_sha256"},
    },
    "author-pdx-s5-binding": {
        "sha256":"717e3a13b8bc95111daee369217fb095324169d5e3d2805d0247a8d75d46f838",
        "schema":"mf007-author-pdx-s5-fragment-v1", "role":"PDX",
        "scope":"TYPED_AUTHOR_EDGE_REFERENCE_FRAGMENT_ONLY_NO_POI_ROWS",
        "require":{"base_commit":c.BASE,"full_pdx":False,"installed":False,"live_provider":False,
                   "graph_body_unmodified":True,"created_poi_rows":0,"created_s8_iof_il":0,
                   "logical_occurrences_bound":114653,"physical_s5_bound":116090},
        "bind":{"held_mp0_sha256":"mp0_sha256","source_osm_sha256":"source_sha256",
                "cty_physical_sha256":"cty_sha256"},
    },
    "rom-w32a-offline-probe": {
        "sha256":"d0b28b0a539f330dfe0d6595a902f4dc5635c7499982e9f41c89e96ca6f6eb18",
        "schema":"omega-007-rom-probe-offline-receipt-v1", "role":"SYSTEM_SCOPE",
        "scope":"OFFLINE_EXACT_ROM_REFERENCE_AND_SYNTHETIC_ABI_ONLY_NO_W32A",
        "require":{"base":c.BASE,"scope":"offline_reference_and_synthetic_abi",
                   "live_filesys_w32a_registration":False,"guest_execution_observed":False,
                   "native_rom_bytes_observed":False,"accepted_gate_01":False},
    },
    "original-media-host-reconciliation": {
        "sha256":"55331ffde3039dcd9378f7fcccbf6bbb3573d8f2f4b7fab21364a152724e7b66",
        "schema":None, "role":"MEDIA_SCOPE",
        "scope":"EIGHT_EXACT_ORIGINALS_HOST_CROSSCHECK_ONLY_NOT_CDFS",
        "require":{"base":c.BASE,"scope":"host reader cross-check, not native CDFS","match.7184.db_files":23},
    },
}


def describe(kind, proof, context):
    if kind not in APPROVED:
        raise ValueError("unreviewed detached 007 evidence class")
    record = APPROVED[kind]
    c.need(proof.get("schema") == record["schema"] and proof.get(record.get("verdict_key","release")) in ("NO_GO","BLOCKER 001 / NO_GO"),
           "wrong detached evidence version or release class")
    # Review policy documents exactly what the receipt cannot establish, and
    # any artifact identities it must have checked. No claims field is forwarded.
    for selector,want in record.get("require",{}).items():
        actual = proof
        for part in selector.split("."):
            c.need(type(actual) is dict and part in actual,"missing reviewed receipt field")
            actual = actual[part]
        c.need(c.canon(actual)==c.canon(want),"unreviewed evidence scope or object identity")
    for selector,which in record.get("bind",{}).items():
        actual = proof
        for part in selector.split("."):
            c.need(type(actual) is dict and part in actual,"missing exact binding")
            actual = actual[part]
        c.need(actual == context[which] and c.pinstr(actual),"detached proof belongs to another graph/source")
    return {"role":record["role"], "scope":record["scope"], "no_native_gate_claim":True}


def make(previous, nested, extras):
    profile=previous["config"]["profile"]
    prior={}
    f=nested/"receipts/DETACHED-COMPONENTS.json"
    if profile==c.FROZEN:
        raw=c.read(f)
        doc=c.json_strict(raw)
        c.need(doc["schema"]=="omega006-detached-component-receipts-v1" and doc["release"]=="NO_GO"
               and doc["no_held_resource_changed_or_added"] is True and set(doc["attached"])==set(c.KNOWN)
               and doc["source_snapshot_sha256"]==previous["source"]["sha256"],
               "wrong 006 detached evidence packet")
        for k,row in sorted(doc["attached"].items()):
            c.need(c.pinstr(row["receipt_sha256"]),"unverified 006 receipt")
            prior[k]=dict(sha256=row["receipt_sha256"],role=row["role"],scope=row["classification"])
        prior_sha=c.digest(raw)
    else:
        c.need(not f.exists() and not f.is_symlink(),"straight control has no imported detached receipt")
        prior_sha=None
    context=dict(source_sha256=previous["source"]["sha256"],
                 mp0_sha256=previous["resource_inventory"]["MP0"]["artifacts"][0]["sha256"])
    roles=c.needed_roles(profile,previous)
    for role in ("FEA","CTY"):
        if role in roles:
            context[role.lower()+"_sha256"]=previous["resource_inventory"][role]["artifacts"][0]["sha256"]
    attachments={}
    for arg in extras:
        kind,sep,name=arg.partition("=")
        c.need(sep=="=" and bool(name) and kind in APPROVED and kind not in attachments,
               "unknown or duplicate detached proof selector")
        p=Path(name)
        raw=c.read(p,expected=APPROVED[kind]["sha256"])
        attachments[kind]=dict(sha256=c.digest(raw),**describe(kind,c.json_strict(raw),context))
    return dict(schema=c.EVIDENCE_SCHEMA,release=c.OPEN,legacy_receipt_inventory=prior,
                upstream_packet_sha256=prior_sha,reviewed_new_observations=attachments,
                graph_scope=context,held_resource_changes=0,acceptance_gates_closed_here=[])
