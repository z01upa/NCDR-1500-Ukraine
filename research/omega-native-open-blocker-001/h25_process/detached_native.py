"""Compare actual native S7 collector bytes with/without other RD rows.

Protected inputs are read-only. Staged caller orders; no provider or session.
"""
import argparse
import json
from pathlib import Path

from detached_transaction import parse, payloads, require, sha, verify
from s7_native import collect, normalize, select, vm_factory

ORDERS = ((19, 40), (40, 19))
CHOICE = {(19,40): "0x00013013", (40,19): "0x00028015"}


def run(base, typed, street, full, modules, vm):
    sr = verify(street, base, typed)
    fr = verify(full, base, typed)
    require(sr["selected_rd"] == [1106] and fr["selected_rd"] == "ALL_H23_RD", "wrong control scopes")
    scopes = {
        "street_only": payloads(street["detached_s7_payloads_hex"]),
        "all_h23_rd": payloads(full["detached_s7_payloads_hex"]),
    }
    stock,node,out,stack = vm_factory(modules,vm)
    results = {}
    for order in ORDERS:
        assembled = {}
        for label, data in scopes.items():
            prefix = None
            steps, rows, matches = [], [], []
            for parcel in order:
                wire = data[parcel]; n = len(wire)//7
                # No host RD prefilter: pass every S7 row for each selected
                # parcel. The unchanged collector is responsible for filtering.
                normal,_ = normalize(stock,node,out,7,wire,n)
                result,prefix = collect(stock,node,out,stack,parcel,1106,7,normal,wire,n,initial=prefix)
                steps.append(result["steps"])
                rows.append(n)
                matches.append(result["returned"])
            raw, _ = prefix
            require(len(raw) == 48*52, "unexpected native highway association count")
            require(sum(row == bytes.fromhex("18300100") for row in
                        (raw[i:i+4] for i in range(0,len(raw),52))) == 1, "control key absent/repeated")
            chosen = select(stock,node,out,stack,raw,0)
            require(chosen["found"] is True and chosen["selected_key"] == CHOICE[order],
                    "unexpected native no-number selection")
            assembled[label] = (raw,chosen,dict(bytes_sha256=sha(raw), source_rows=rows,
                                               matched_rows=matches, collector_steps=steps))
        pure, mixed = assembled.values()
        require(pure[:2] == mixed[:2], "other RD rows altered the native result")
        require(sum(mixed[2]["source_rows"]) > sum(pure[2]["source_rows"]), "no actual unrelated RD rows")
        results["->".join(map(str,order))] = {
            "native_candidate_buffers_byte_equal": True, "candidate_bytes": len(pure[0]),
            "choice_both_scopes": pure[1], "street_only": pure[2], "all_h23_rd": mixed[2],
        }
    return dict(schema="h25-native-transaction-contrast-v1",
                scope="unfiltered real S7 parcel buffers, unchanged Siemens native leaves, caller-ordered parcels",
                stock_media_registration_executed=False, stock_destination_executed=False,
                native_accepted=False, release="NO_GO", results=results)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("h23_archive","typed","street_transaction","full_transaction","modules","vm"):
        p.add_argument(name,type=Path)
    a = p.parse_args()
    out = run(a.h23_archive.read_bytes(), *(parse(p.read_bytes()) for p in
              (a.typed,a.street_transaction,a.full_transaction)), a.modules,a.vm)
    print(json.dumps(out,indent=2,sort_keys=True))
