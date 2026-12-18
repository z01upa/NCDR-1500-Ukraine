"""Actual older H6 physical archive vs the strict H26 single-member identity gate."""
import argparse
import io
from pathlib import Path
import struct
import zipfile

from native_open_transaction import anchor, canonical, digest, require, require_member_identity

H6_ARCHIVE = "b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c"
H6_MEMBERS = {
    "MP0": "KHARKIV-PISOCHYN-NON-DRIVABLE.mp0lab",
    "FEA": "KHARKIV-PISOCHYN.NON_DRIVABLE.fealab",
    "CTY": "CTY.NON_DRIVABLE.zip1lab",
}

def run(evidence_dir, archive):
    tx = anchor(evidence_dir)["TRANSACTION.json"]["resources"]
    raw = archive.read_bytes()
    require(digest(raw) == H6_ARCHIVE, "not the exact H6 source archive")
    rows = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for name, path in sorted(H6_MEMBERS.items()):
            member = z.read(path)
            admitted = True
            try:
                require_member_identity(name, member, tx[name])
            except ValueError:
                admitted = False
            require(admitted == (name != "MP0"), "H6 → H26 controlled contrast changed")
            rows[name] = {"authentic_h6_sha256": digest(member), "h6_length": len(member),
                          "exact_h26_member_identity": admitted}
            if name == "MP0":
                n = struct.unpack_from("<I",member,86)[0]
                rows[name]["h6_catalogue_entries"] = n
                rows[name]["h26_catalogue_entries_from_pinned_receipt"] = 82
    return {"scope":"H6 original physical controls vs H26 exact hash allowlist, no stock call",
            "h6_archive_sha256": H6_ARCHIVE, "rows": rows, "native_accepted": False,
            "physical_h26_mp0_verified": False, "release": "NO_GO"}

if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("h26_evidence_dir",type=Path)
    p.add_argument("h6_archive",type=Path)
    a=p.parse_args()
    print(canonical(run(a.h26_evidence_dir,a.h6_archive)).decode(),end="")
