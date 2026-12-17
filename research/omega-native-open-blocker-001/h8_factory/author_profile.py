"""Attach sourced author geography to reviewed H7 controls, without native IDs."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import zipfile

from upper_group import UpperGroup, plan_upper_groups, verify_receipt
from verify_hierarchy import verify as verify_h7

H7={
    "kharkiv":"cde84fa4224ee91af6d44a9de49ea58bc0879ad4a8aefd963ae80f08de8d2803",
    "greater":"8ff67a12f01964d06a3b3d56b41b406b8357568aeebb04492b3a049353f55334",
}
GEO_SHA="e376b421bf047e6b7aa7d6d28c1964c8700cb466d53aea1f4628071aa2480ed8"
GEO_FILE=Path(__file__).with_name("AUTHOR-GEOGRAPHY.json")
MAX=8*1024*1024


def hash_bytes(value):
    return sha256(value).hexdigest()


def author_receipt(profile,h6,h7,geo):
    if profile not in H7 or not 0<len(h7)<=MAX or hash_bytes(h7)!=H7[profile]:
        raise ValueError("wrong pinned H7 package")
    if hash_bytes(geo)!=GEO_SHA:
        raise ValueError("wrong reviewed geography ledger")
    verify_h7(profile,h6,h7)
    with zipfile.ZipFile(io.BytesIO(h7)) as z:
        prior=json.loads(z.read("H7-MANIFEST.json"))
    geography=json.loads(geo)
    names=("KHARKIV",) if profile=="kharkiv" else ("KHARKIV","PISOCHYN")
    places={name:geography["settlements"][name] for name in names}
    oblasts={item["oblast"] for item in places.values()}
    raions={item["raion"] for item in places.values()}
    if len(oblasts)!=1 or len(raions)!=1 or len({item["hromada"] for item in places.values()})!=len(names):
        raise ValueError("author map assumptions do not match sourced entities")
    group_key=next(iter(oblasts))
    group=UpperGroup(group_key,geography["shared_oblast_source"],GEO_SHA)
    results={}
    for name,control in prior["controls"].items():
        src=control["plan"]
        if len(src["city_to_cny"])!=len(names) or len(src["cny_to_stt"])!=len(names):
            raise ValueError("no one-to-one row-to-settlement evidence")
        stt_count=len(src["stt_labels"])
        if stt_count not in (1,2):
            raise ValueError("unexpected H7 control shape")
        targets=tuple(group_key for _ in range(stt_count))
        receipt,pin=plan_upper_groups(revision_sha256=H7[profile],h7_control_sha256=control["plan_sha256"],
            ordered_groups=(group,),stt_parent_keys=targets)
        verify_receipt(receipt,expected_digest=pin,expected_revision=H7[profile],expected_control=control["plan_sha256"])
        results[name]={"field_allocation":receipt,"receipt_sha256":pin,
                       "h7_cty_labels_in_ordinal_order":list(names),
                       "native_geographic_level_proven":False}
    return {"profile":profile,"h7_archive_sha256":H7[profile],"geography_ledger_sha256":GEO_SHA,
            "public_author_geography":places,"h7_control_receipts":results,
            "preferred_lab_control":"single_city" if profile=="kharkiv" else "shared_stt_distinct_cny",
            "preference_not_oem_evidence":True,"release":"NO_GO","native_accepted":False,
            "stt_plus_60_native":None}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("profile",choices=H7)
    p.add_argument("h6",type=Path)
    p.add_argument("h7",type=Path)
    a=p.parse_args()
    try:
        with a.h6.open("rb") as s,a.h7.open("rb") as t:
            receipt=author_receipt(a.profile,s.read(MAX+1),t.read(MAX+1),GEO_FILE.read_bytes())
        print(json.dumps(receipt,indent=2,sort_keys=True))
    except (OSError,ValueError,KeyError,TypeError,zipfile.BadZipFile) as e:
        p.exit(2,f"H8 control: {e}\n")


if __name__=="__main__":
    main()
