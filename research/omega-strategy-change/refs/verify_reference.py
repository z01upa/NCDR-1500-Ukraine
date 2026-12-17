"""Bind a local read-only research input to the prior Navteq inventory."""
import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import sys

EXPECTED_MANIFEST = "4f89232db8240787ac4434624b62861d8e7dc9c60e16434b625aec8fa6526724"
REGIONS = {f"CD_{i}" for i in (7178, 7182, 7183, 7184, 7185, 7186, 7187, 7188)}
UPDATE = "CD_7190"
EXTS = {"FEA", "MP0", "PDX", "IOF", "IL", "RD"}

def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field in inventory")
    return result

def load(path, expected=EXPECTED_MANIFEST):
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != expected:
        raise ValueError("inventory identity mismatch")
    rows = json.loads(raw, object_pairs_hook=unique)["discs"]
    by_id = {r["disc"]: r for r in rows}
    if set(by_id) != REGIONS | {UPDATE} or len(rows) != len(by_id):
        raise ValueError("bad corpus")
    if (any(by_id[k]["reference_class"] != "REGIONAL_MAP" for k in REGIONS)
        or by_id[UPDATE]["reference_class"] != "UPDATE_MEDIA_NOT_REGIONAL_BASELINE"):
        raise ValueError("bad reference class")
    return by_id

def verify(discs, region, resource, file):
    if region not in REGIONS or resource not in EXTS:
        raise ValueError("not a regional research resource")
    rows = [r for r in discs[region]["inventory"]
            if r["path"].startswith("DB/") and
            r["path"].upper().endswith("." + resource)]
    # Reject ambiguous extension matches rather than choosing the first.
    if len(rows) != 1:
        raise ValueError("no unique inventory entry")
    row = rows[0]
    with file.open("rb") as stream:
        if file_digest(stream, "sha256").hexdigest() != row["sha256"] or stream.tell() != row["bytes"]:
            raise ValueError("resource identity mismatch")
    return row["path"]

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("inventory", type=Path)
    p.add_argument("region", choices=sorted(REGIONS))
    p.add_argument("resource", choices=sorted(EXTS))
    p.add_argument("file", type=Path)
    a = p.parse_args()
    try:
        name = verify(load(a.inventory), a.region, a.resource, a.file)
    except (KeyError, ValueError, OSError) as err:
        print(err, file=sys.stderr)
        return 2
    print(a.region, name, "SHA-256 matches prior inventory; offline identity only")
    return 0

if __name__ == "__main__":
    sys.exit(main())
