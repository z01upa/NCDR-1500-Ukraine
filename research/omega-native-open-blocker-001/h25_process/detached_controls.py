"""Canonical H25 disabled-transaction replay: no stock module is called here."""
import argparse
from copy import deepcopy
import json
from pathlib import Path

import detached_transaction as gate


def staged(archive, typed, compilation):
    wires, selection, declared = gate.compiled_view(compilation)
    t = gate.build(archive, typed, wires, selected_rd=selection)
    received = t["receipt"]
    gate.require([received[k] for k in ("occurrences", "two_copy_occurrences", "physical_s5_refs")] ==
                 declared, "compiler counts differ from independent rebuild")
    return t


def edit_row(source, parcel, s5, change):
    records = [r for r in source["parcels"] if r["parcel"] == parcel]
    if len(records) != 1:
        raise RuntimeError("control parcel must be unique")
    target = records[0]
    bank = bytes.fromhex(target["wire_hex"])
    rows = [bank[i:i + 7] for i in range(0, len(bank), 7)]
    where = [i for i, row in enumerate(rows) if int.from_bytes(row[:2], "little") == s5]
    if len(where) != 1:
        raise RuntimeError("control row must be unique")
    i = where[0]
    before = rows[i]
    after = change(before)
    rows[i:i + 1] = [after] if after is not None else []
    data = b"".join(rows)
    if not data:
        source["parcels"].remove(target)
    else:
        target.update(rows=len(rows), wire_hex=data.hex(), wire_sha256=gate.sha(data))
    return int.from_bytes(before[3:7], "little")


def run(archive, typed, street, full):
    scope_results, negative = {}, {}

    def deny(label, expected, fn):
        try:
            fn()
        except ValueError as e:
            gate.require(expected in str(e), "control did not reach intended rejection: " + label)
            negative[label] = str(e)
        else:
            raise RuntimeError("control was not rejected: " + label)

    for name, compiled in (("kosmichna", street), ("all-h23-rd", full)):
        a = staged(archive, typed, compiled)
        b = staged(archive, typed, deepcopy(compiled))
        gate.require(gate.canon(a) == gate.canon(b), "deterministic staging failed")
        gate.require(gate.verify(a, archive, typed) == a["receipt"], "independent verified receipt differs")
        scope_results[name] = a["receipt"] | {
            "transaction_sha256": gate.sha(gate.canon(a) + bytes((10,))),
            "compiler_output_sha256": gate.sha(gate.canon(compiled) + bytes((10,))),
            "fresh_stage_comparison_equal": True,
        }

    # Change an existing association to a separately valid RD ordinal in the
    # other city; re-sign the changed per-parcel digest without modifying H23.
    _, cities = gate.verify_h23(archive)
    wrong_rd = next(i for i, city in enumerate(cities) if city == 1)
    changed = deepcopy(street)
    gate.require(edit_row(changed,19,24,lambda b:b[:3]+wrong_rd.to_bytes(4,"little")) == 1106,
                 "wrong geometry control")
    deny("valid_other_city_rd_same_wire_width_and_rehashed", "exact RD/S5",
         lambda: staged(archive, typed, changed))

    changed = deepcopy(street)
    pair = next(refs for _,rd,refs in typed["records"].values() if rd == 1106 and len(refs) == 2)
    _, parcel, s5 = pair[1]
    edit_row(changed, parcel, s5, lambda b:None)
    changed["physical_rows"] -= 1
    changed["multi_copy_occurrences"] -= 1
    deny("one_proven_reciprocal_copy_omitted_and_rehashed", "parcel count",
         lambda: staged(archive, typed, changed))

    changed = deepcopy(street)
    edit_row(changed, 19, 24, lambda b:b[:2]+bytes((1,))+b[3:])
    deny("unknown_s7_tag_with_valid_parcel_sha", "unexpected S7",
         lambda: staged(archive, typed, changed))

    changed = deepcopy(street); changed["physical_rows"] += 1
    deny("false_compiler_aggregate", "compiler counts",
         lambda: staged(archive, typed, changed))

    data = staged(archive, typed, street)
    deny("different_h23_archive_same_zip_members", "canonical pinned",
         lambda: gate.verify(data, archive + b"H25 external trailing bytes", typed))

    changed = deepcopy(typed)
    record = next(r for r in changed["records"].values() if r[1] == 1106)
    record[0] = 1
    deny("changed_typed_owner", "typed proof digest",
         lambda: gate.verify(data, archive, changed))

    data["receipt"]["native_session_observed"] = True
    deny("false_native_session_claim", "integrity/claims",
         lambda: gate.verify(data, archive, typed))
    return dict(schema="h25-transaction-canonical-controls-v1", scopes=scope_results,
                negative=negative, native_accepted=False, hardware_modified=False,
                iso_created=False, release="NO_GO")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("h23_archive", "typed", "kosmichna_compilation", "all_compilation"):
        p.add_argument(name, type=Path)
    a = p.parse_args()
    values = [gate.parse(path.read_bytes()) for path in (a.typed, a.kosmichna_compilation, a.all_compilation)]
    print(json.dumps(run(a.h23_archive.read_bytes(), *values), indent=2, sort_keys=True))
