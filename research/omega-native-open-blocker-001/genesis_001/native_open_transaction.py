"""GENESIS Phase 1: a fail-closed, one-resource experimental H26 transaction.

This gate stages only H26's exact, visibly non-deployable author MP0 under a
laboratory filename. The other seven H26 files are verified as input lineage,
not presumed necessary for first native open. No input can raise native gates.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import struct


BASE = "0be0e2a960e89cdad8c0faa69f3219079fdc942f"
MP0 = "824ec2a50abba48c3657e8c894bba4d16c3dcb765140dad8b2298c7e0130b642"
PURPOSE = "ISOLATED_HOST_FILE_POSITIVE_CONTROL_NOT_A_NATIVE_MAP"
MARKER = b"(*$SIEMENS&^)NO_GO"
FIXTURE = "pinned.NON_DRIVABLE.mp0lab"
AUDIT = "GENESIS-TRANSACTION.json"
EVIDENCE = {
    "TRANSACTION.json": "33994208e69d99d127798e7184a386dc0741e56f62c25075288d23e843fede58",
    "INTEGRATED-PROOF.json": "8f052e44b657c14e9149902828f698cb3c21c03ee37a2f615802a3d37f08e468",
    "NATIVE-STREET.json": "aec7b9aeb5aa59c14c19b0ef89fa5035939048646ff53835f449edf15330c440",
    "RESOURCE-PROOF.json": "06c0bbc63c9ecfcb8d53241479c0e99138340b2c889576c4500f7178ba591435",
}
BASELINE_TYPES = {"CL", "CT", "CTY", "FEA", "MP0", "RD", "RL", "RT"}
INVENTORY = tuple("ABC AFF ASC CL CNY CT CTY FEA IL IOF MG1 MG2 MG3 MP0 PDX PTI PTP RD RL RT STT TYP ZONE.CFG".split())
ENTRY = struct.Struct("<4iI2H")


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def strict(raw):
    def object_pairs(pairs):
        d = dict(pairs)
        require(len(d) == len(pairs), "duplicate JSON member")
        return d
    return json.loads(raw, object_pairs_hook=object_pairs)


def regular_bytes(path, upper_bound, expected_size=None):
    """Never follow a member symlink or read a device, socket, or FIFO."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 <= info.st_size <= upper_bound,
                f"not a bounded regular member: {path.name}")
        if expected_size is not None:
            require(info.st_size == expected_size, f"member size mismatch: {path.name}")
        b = stream.read(upper_bound + 1)
        require(len(b) == info.st_size, f"member changed while reading: {path.name}")
    return b


def anchor(evidence_dir):
    exact = {}
    for name, expected in sorted(EVIDENCE.items()):
        raw = regular_bytes(evidence_dir / name, 100_000)
        require(digest(raw) == expected, f"untrusted receipt: {name}")
        exact[name] = strict(raw)
    m, i, n, r = (exact[k] for k in ("TRANSACTION.json", "INTEGRATED-PROOF.json",
                                     "NATIVE-STREET.json", "RESOURCE-PROOF.json"))
    require(m["schema"] == "h26-disabled-lab-transaction-v1" and
            m["native_accepted"] is m["drivable"] is m["installable"] is False and
            i["non_installable"] is True and not i["native_accepted"] and
            n["provider_opened"] is False and not r["native_accepted"], "wrong evidence scope")
    rs = m["resources"]
    require(set(rs) == BASELINE_TYPES and m["physical_files"] == len(rs), "H26 inventory mismatch")
    require(rs["MP0"]["sha256"] == i["patched_mp0_sha256"] == n["s7_mp0_sha256"] ==
            r["new_graph"]["mp0_sha256"] == MP0, "H26 MP0 identity mismatch")
    require(n["s7_container_receipt_sha256"] == EVIDENCE["INTEGRATED-PROOF.json"] and
            n["manifest_pin"] == i["s7_manifest_sha256"] and
            i["S7_rows"] == n["full_physical_s7_records"] == r["s7"]["physical_associations"] and
            n["rd_sha256"] == i["rd_sha256"] == rs["RD"]["sha256"], "unlinked H26 sequence receipts")
    require(i["S8_rows"] == i["S9_rows"] == 0 and i["parcels"] == r["new_catalogue_parcels"] ==
            n["spatial"]["catalogue_parcels"], "H26 physical scope changed")
    for name, item in rs.items():
        require(Path(item["file"]).name == item["file"] and
                item["bound_to_mp0_sha256"] == MP0, f"bad H26 member identity: {name}")
        if name != "MP0":
            linked = r["resource_comparison"]["unchanged_resources"][name]
            require(linked["physical_sha256"] == item["sha256"] and
                    linked["bytes"] == item["bytes"], f"unlinked H26 member: {name}")
    return exact


def structural_mp0(raw, integrated):
    require(raw.startswith(MARKER) and len(raw) >= 114, "not the disabled H26 author MP0")
    n = struct.unpack_from("<I", raw, 86)[0]
    require(n == struct.unpack_from("<H", raw, 112)[0] == integrated["parcels"],
            "catalogue count differs")
    start = 114 + 28 * n
    require(start < len(raw) and raw[114 + 24*n : start] == bytes(4*n), "unsupported catalogue")
    rows = list(ENTRY.iter_unpack(raw[114 : 114 + 24*n]))
    at = start
    for w, s, e, north, offset, logical, stored in sorted(rows, key=lambda row: row[4]):
        require(w <= e and s <= north and offset == at and 46 <= logical <= 65535 and
                0 < stored <= logical and offset + stored <= len(raw),
                "invalid directory envelope")
        at += stored
    require(at == len(raw) and len(raw)-start == integrated["physical_data_bytes_after_catalogue"] and
            max(row[5] for row in rows) == integrated["max_logical_parcel"] and
            max(row[6] for row in rows) == integrated["max_stored_parcel"],
            "catalogue does not match accepted H26 envelope")
    require(struct.unpack_from("<4i", raw, 94) == (min(r[0] for r in rows), min(r[1] for r in rows),
                                                     max(r[2] for r in rows), max(r[3] for r in rows)),
            "overall bounds mismatch")
    return {"catalogue_entries": n, "physical_payload_start": start,
            "physical_payload_bytes": len(raw)-start,
            "observed_uninterpreted_hex": {f"+{o}/{size}": raw[o:o+size].hex()
                for o,size in ((32,16),(48,16),(64,16),(84,2),(90,4))}}


def require_member_identity(name, data, row):
    require(len(data) == row["bytes"] and digest(data) == row["sha256"],
            f"H26 file bytes differ: {name}")


def verify_h26(directory, exact):
    require(directory.is_dir() and not directory.is_symlink(), "refuse non-directory H26 source")
    prod = exact["TRANSACTION.json"]["resources"]
    expected = {row["file"] for row in prod.values()} | {"H26-LAB-MANIFEST.json"}
    require({p.name for p in directory.iterdir()} == expected, "H26 source members differ")
    manifest = regular_bytes(directory / "H26-LAB-MANIFEST.json", 100_000)
    require(digest(manifest) == EVIDENCE["TRANSACTION.json"], "local H26 manifest differs")
    mp0 = None
    for name, row in sorted(prod.items()):
        b = regular_bytes(directory / row["file"], row["bytes"], row["bytes"])
        require_member_identity(name, b, row)
        if name == "MP0":
            mp0 = b
    assert mp0 is not None
    return mp0, structural_mp0(mp0, exact["INTEGRATED-PROOF.json"])


def gate_report(exact, local=None, physical=None, staged=False):
    m = exact["TRANSACTION.json"]
    i = exact["INTEGRATED-PROOF.json"]
    n = exact["NATIVE-STREET.json"]
    payload = None if local is None else {
        "file": FIXTURE if staged else None,
        "sha256": digest(local), "size": len(local), "host_catalogue_check": physical}
    gates = {
        "1_MINIMUM_RESOURCE_SET": ["PENDING", "Eight lab resources and a 23-kind inventory do not establish first-open necessity."],
        "2_AUTHOR_METADATA": ["BLOCKED", "No validated author region identity or coherent ZONE.CFG/ABC/catalog metadata."],
        "3_STOCK_REGION_RECOGNITION": ["NOT_RUN", "No stock recognition of an author region."],
        "4_STOCK_MP0_OPEN": ["NOT_RUN", "Host file verification is not a returned stock file object."],
        "5_LIVE_PROVIDER_BYTES": ["NOT_RUN", "No provider-owned reads; host-supplied buffers do not count."],
        "6_STOCK_DECOMPRESSION": ["NOT_RUN", "H26 isolated parsing is not chained to a live read of the same block."],
        "7_AUTHOR_GEOMETRY": ["ISOLATED_CONTROL_ONLY", "Exact H26 stock leaf geometry and slot proof have no live provider origin."],
        "8_ATLAS_FRAME": ["NOT_RUN", "A geometry/position slot does not yield a rendered frame."],
    }
    return {
        "schema": "genesis-first-open-staged-control-v1",
        "source_h26_commit": BASE, "scope": PURPOSE,
        "state": ("STAGED_HOST_CONTROL" if staged else ("AUDITED_LOCAL_H26" if local else "RECEIPT_ONLY")),
        "gate_passes": 0, "gates": {k: {"status": v[0], "why": v[1]} for k,v in gates.items()},
        "pinned_evidence_sha256": dict(EVIDENCE), "baseline_lab_members": m["resources"],
        "inventory_only_not_in_h26": [k for k in INVENTORY if k not in m["resources"]],
        "physical_files_verified_here": (8 if local is not None else 0),
        "host_control_mp0": payload,
        "resource_policy": ("Only exact H26 MP0 may be copied as a host probe. Seven baseline peers "
                            "are lineage only, not recommended omission from a native map. No "
                            "dummies, OEM-derived header bytes, live status or identifiers emitted."),
        "stub_register": [
            {"item": "S5 edge length word", "value": 1, "evidence": "H26 NATIVE-STREET.json control",
             "behavior": "half-of-stored-word is 0, first vertex, not real length or valid route",
             "policy": "routing forbidden"},
            {"item": "MP0 +90", "value": i["mp0_plus_90"],
             "evidence": "H26 integrated proof", "behavior": "not filled in this transaction"},
            {"item": "regional metadata", "value": None, "policy": "unsynthesized; gate 2 stays closed"},
        ],
        "isolated_h26_control": {"selected_key": n["selected"]["selected_key"],
                                 "catalogue": n["spatial"]["catalogue_parcels"],
                                 "candidate_count": n["matched_s7"], "live_provider": False},
        "no_iso": True, "drivable": False, "installable": False, "native_accepted": False,
        "release": "NO_GO",
    }


def canonical(report):
    return (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()


def stage(target, mp0, report):
    require(report["state"] == "STAGED_HOST_CONTROL" and
            report["scope"] == PURPOSE and report["installable"] is False and
            report["gate_passes"] == 0 and report["release"] == "NO_GO", "unexpected stage policy")
    require(digest(mp0) == MP0 and report["host_control_mp0"]["sha256"] == MP0,
            "can only stage exact H26 control")
    target.mkdir(mode=0o700, exist_ok=False)
    files = {FIXTURE: mp0, AUDIT: canonical(report)}
    written = []
    try:
        for name, contents in sorted(files.items()):
            child = target / name
            with child.open("xb") as stream:
                written.append(child)
                stream.write(contents)
            require(regular_bytes(child, len(contents), len(contents)) == contents, "stage readback")
    except BaseException:
        for child in written:
            child.unlink(missing_ok=True)
        target.rmdir()
        raise


def run(evidence_dir, h26=None, output=None):
    require(output is None or h26 is not None, "receipt-only operations cannot create binary outputs")
    exact = anchor(evidence_dir)
    if h26 is None:
        return gate_report(exact)
    mp0, physical = verify_h26(h26, exact)
    report = gate_report(exact, mp0, physical, staged=output is not None)
    if output is not None:
        stage(output, mp0, report)
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("h26_evidence_dir", type=Path)
    p.add_argument("--h26", type=Path, help="canonical nine-file H26 lab transaction folder")
    p.add_argument("--out", type=Path, help="new directory for MP0 host control + blocked gate manifest")
    a = p.parse_args()
    try:
        print(canonical(run(a.h26_evidence_dir, a.h26, a.out)).decode(), end="")
    except (OSError, ValueError) as err:
        p.exit(2, f"transaction rejected: {err}\n")


if __name__ == "__main__":
    main()
