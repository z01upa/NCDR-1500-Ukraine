"""Cross-check native street-candidate evidence against freshly rebuilt wire bytes."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from

from mf002_replay_audit import MP0, MP0_NAME, check, json_data, regular
from mf003_intersection_crosscheck import RD_PIN, read_named_keys


def run(tx, receipt_bytes):
    source = json_data(receipt_bytes)
    check(source["mp0_after_sha256"] == MP0 and source["release"] == "NO_GO"
          and all(source[key] is False for key in ("provider_opened", "native_city_street_public_api",
                  "live_GetLocation", "DB_CoLocation", "SetDestination", "routes", "manoeuvres")),
          "not the bounded street witness")
    mp0 = regular(tx, "disabled/" + MP0_NAME).read_bytes()
    rd = regular(tx, "disabled/DUAL.NON_DRIVABLE.rdlogical").read_bytes()
    check(sha256(mp0).hexdigest() == MP0 and sha256(rd).hexdigest() == RD_PIN, "wrong fresh graph or RD")
    named = read_named_keys(mp0)
    cases = []
    for case in source["controls"]:
        host, spatial = case["host_lookup"], case["spatial"]
        target, city = host["rd"], host["city"]
        check(0 <= target < 2976 and city in (0, 1), "RD owner outside isolated profile")
        rd_wire = rd[94+60*target:94+60*(target+1)]
        check(unpack_from("<I", rd_wire, 0)[0] == city
              and rd_wire[24:60].rstrip(b"\0").decode("ascii") == case["road"]
              and sha256(rd_wire).hexdigest() == host["rd_row_sha256"], "RD owner or label differs")
        rows = sorted((p, e) for (p, e), which in named.items() if which == target)
        order = spatial["emitted_parcels"]
        check(len(order) == len(set(order)) and {p for p, _ in rows} <= set(order),
              "receipt parcel sequence omitted named edge ownership")
        forward = [p*4096 + e for parcel in order for p, e in rows if p == parcel]
        contrary = [p*4096 + e for parcel in reversed(order) for p, e in rows if p == parcel]
        candidate_hash = sha256(b"".join(pack("<I", key) for key in forward)).hexdigest()
        check(len(forward) == case["matched"] and len({p for p, _ in rows}) == case["matched_parcels"]
              and candidate_hash == case["candidate_keys_sha256"], "wire S7 candidate sequence differs")
        check(forward and case["selected"]["query"] == 0 and case["selected"]["exact"] is True
              and int(case["selected"]["selected_key"], 16) == forward[0],
              "bounded unnumbered selection does not match the first wire candidate")
        reverse = case["reversed_parcel_order_control"]
        check(reverse["query"] == 0 and reverse["exact"] is True and forward[0] != contrary[0]
              and int(reverse["selected_key"], 16) == contrary[0],
              "reversed parcel selection differs from first reversed wire candidate")
        check(case["positive_house_query_negative"]["exact"] is False,
              "numerical query claims a hit with absent S8 and S9")
        cases.append({"city": case["city"], "road": case["road"], "rd_ordinal": target,
                      "candidates": len(forward), "candidate_keys_sha256": candidate_hash,
                      "first_key": f"0x{forward[0]:08x}", "first_reversed_key": f"0x{contrary[0]:08x}"})
    check(len(cases) == 3 and len({case["rd_ordinal"] for case in cases}) == 3, "missing control road")
    return {
        "schema": "map-factory-003-street-witness-byte-crosscheck-v1",
        "scope": "independent check of physical S7 membership and order given reported native parcel order",
        "candidate_counts_and_key_sequences_equal": True, "cases": cases, "mp0_sha256": MP0,
        "primary_street_receipt_sha256": sha256(receipt_bytes).hexdigest(),
        "native_routing_executed": False, "native_accepted": False, "release": "NO_GO",
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("transaction", type=Path)
    p.add_argument("native_street_receipt", type=Path)
    a = p.parse_args()
    try:
        print(json.dumps(run(a.transaction, a.native_street_receipt.read_bytes()), indent=2, sort_keys=True))
    except (ValueError, KeyError, TypeError, IndexError, OSError) as exc:
        p.exit(2, f"cross-check blocked: {exc}\n")


if __name__ == "__main__":
    main()
