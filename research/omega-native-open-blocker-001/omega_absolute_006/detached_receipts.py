"""Typed, SHA-pinned evidence from sibling experiments; never adds a held resource."""
from pathlib import Path

import registry_contract as c

PATH = "receipts/DETACHED-COMPONENTS.json"
# Reviewed source file hashes, not attestations of live execution or author provenance.
PINS = {
    "fea-ownership-corpus": "482ff24c7c7227358e9b0ad0e1e7285aec455d465f54eeb2039f473b01d15883",
    "pdx-secondary-corpus": "75df2ee2573f813426e530c2432ec418bcebcee30ed25b36fa4111643180d6d6",
    "pdx-native-integer-leaves": "ac5bc4d6b992563fb3d40eb5411f3f1293fad8c90ef6798d90dc1da08496c01f",
    "road-ir": "5f416bc3025b23033578254382047939a401d7f9cb36119608b5d85231eaddd6",
    "fea-author-closed-cells": "65bbed50845f29786a9ffb763b6286a56b5522b61c4e570ce01840ddf33f9da9",
}
EDITIONS = {"7178","7182","7183","7184","7185","7186","7187","7188"}


def audit(kind, doc, resources, original_sha):
    def scope(expected):
        c.need(doc["schema"] == expected and doc["release"] in ("NO_GO","BLOCKER 001 / NO_GO"),
               "wrong detached evidence schema or scope")
    if kind == "fea-ownership-corpus":
        scope("mf6-original-type190-tile-census-v1")
        c.need(doc["opaque_or_proprietary_bytes_emitted"] is False and set(doc["by_edition"]) == EDITIONS,
               "missing original Atlas controls")
        observed = doc["total_drawables"]
        c.need(observed["records"] == 405743 and observed["absolute_outside_closed"] == 0
               and observed["records_with_east_or_north_boundary"] > 0, "wrong Atlas cell census")
        return dict(role="FEA", classification="ORIGINAL_GEOMETRY_CORPUS_ONLY",
                    type190_records=observed["records"], outside_closed_cell=0,
                    not_author_data=True, native_frame=False)
    if kind == "pdx-secondary-corpus":
        scope("mf006-secondary-pdx-eight-editions-v1")
        c.need(doc["base_commit"] == c.BASE and set(doc["originals"]) == EDITIONS
               and doc["complete_author_pdx"] is False and doc["selection_or_sorting_reconstructed"] is False,
               "wrong original PDX directory replay evidence")
        return dict(role="PDX", classification="ORIGINAL_SELECTED_ORDER_REPLAY_ONLY",
                    totals=doc["totals"], full_pdx=False, native_read=False)
    if kind == "pdx-native-integer-leaves":
        scope("mf006-native-pdx-neighborhood-v1")
        c.need(doc["base_commit"] == c.BASE and doc["native_file_read"] is False
               and doc["full_native_findblock"] is False and doc["synthetic_success_status"] is False
               and doc["executed_stock_integer_helpers"] is True, "wrong bounded PDX evidence")
        return dict(role="PDX", classification="BOUNDED_STOCK_INTEGER_LEAVES_ONLY",
                    totals=doc["totals"], full_pdx=False, native_read=False)
    if kind == "road-ir":
        scope("omega006-road-ir-reproducibility-v1")
        c.need(all(doc[x] is True for x in ("byte_equal_clean_compilations","byte_equal_independent_replays",
                                           "sqlite_binary_and_canonical_receipts_equal","wrong_revision_rejected_in_exact_readback")),
               "road IR repeat or mixed-revision control missing")
        doc = doc["independent_readback"]
        scope("omega006-road-ir-independent-readback-v1")
        b = doc["mp0_binding"]
        c.need(doc["source"]["osm_sha256"] == original_sha and original_sha == c.H26_OSM
               and b["exact_full_mf005_mp0_sha256"] == c.digest(resources["MP0"]) == c.CANDIDATE
               and doc["native_acceptance_not_verified"] is True and doc["independent_writer_imported"] is False,
               "road IR belongs to another build or claims native success")
        return dict(role="MP0", classification="READ_ONLY_SOURCE_ROAD_IR",
                    logical_ir_sha256=doc["db_logical_sha256"], full_mp0_sha256=c.CANDIDATE,
                    ordered_source_relations_bound=b["relation_path_projection"]["all_occurrences_resolved_with_all_physical_copies"],
                    wire_turn_restrictions_written=False, native_read=False)
    if kind == "fea-author-closed-cells":
        scope("mf6-candidate-fea-closed-cell-native-leaves-v1")
        c.need(doc["base_commit"] == c.BASE and doc["regression_MF005_sha256"] == c.digest(resources["FEA"]) == c.CANDIDATE_FEA
               and doc["graph_binding"]["mf005_mp0_sha256"] == c.digest(resources["MP0"]) == c.CANDIDATE
               and all(doc[k] is False for k in ("native_full_fea_open","native_atlas_frame","live_provider","iso_created",
                                                 "system_replies_substituted","siemens_code_modified")),
               "wrong FEA/MP0/Atlas scope or active frame claim")
        tiles=doc["held_author_profile"]
        c.need(set(tiles) == {"Kharkiv","Pisochyn"} and all(c.hexpin(w["writer"]["sha256"]) for w in tiles.values()),
               "candidate per-city hash missing")
        return dict(role="FEA", classification="AUTHOR_CANDIDATES_QUARANTINED",
                    candidate_fea_sha256={k:w["writer"]["sha256"] for k,w in sorted(tiles.items())},
                    native_frame=False, retained_held_fea_sha256=c.CANDIDATE_FEA)
    raise ValueError("no reviewed adapter")


def check(items, resources, source):
    c.need(type(items) in (list,tuple) and 1 <= len(items) <= len(PINS) and set(resources) == c.HELD,
           "reviewed detached receipts attach only to the known H26 profile")
    kinds = {}
    for item in items:
        kind, sep, place = item.partition("=")
        c.need(bool(sep) and bool(place) and kind in PINS and kind not in kinds,
               "unreviewed or duplicate detached evidence selector")
        raw = c.ordinary(Path(place), 2*2**20, PINS[kind])
        kinds[kind] = dict(receipt_sha256=c.digest(raw), **audit(kind, c.strict(raw), resources, source["sha256"]))
    return dict(schema="omega006-detached-component-receipts-v1", release="NO_GO",
                source_snapshot_sha256=source["sha256"], held_mp0_sha256=c.digest(resources["MP0"]),
                no_held_resource_changed_or_added=True, attached=kinds)
