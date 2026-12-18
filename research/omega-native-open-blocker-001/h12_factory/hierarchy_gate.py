"""Apply the H11 group-order invariant to existing H9 plans and verified H7 packages."""
import argparse
import io
from itertools import groupby
import json
from pathlib import Path
import struct
import zipfile

from author_geo import compile_plan
from build_hierarchy import CTY_SHA, MAX, PINS
from h5_verify import decode_zip1
from read_hierarchy import trace
from verify_hierarchy import verify


def dense(seq, n, label):
    if not 1<=n<=len(seq) or any(type(i) is not int or not 0<=i<n for i in seq):
        raise ValueError(f"{label}: invalid ordinal or missing group")
    if any(k!=i for i,k in enumerate(k for k,_ in groupby(seq))) or len(set(seq))!=n:
        raise ValueError(f"{label}: noncontiguous ordinal blocks")


def check_runs(city_refs, cny_refs, stt_count):
    lower=len(cny_refs)
    dense(city_refs,lower,"CTY→CNY")
    dense(cny_refs,stt_count,"CNY→STT")
    dense([cny_refs[i] for i in city_refs],stt_count,"CTY→STT")
    return {"city_rows":len(city_refs),"cny_runs":lower,"stt_runs":stt_count,
            "stt_plus_60_native":None,"native_accepted":False,"release":"NO_GO"}


def compile_checked(spec, *, approved_plan, known_ids):
    plan=compile_plan(spec,approved_plan=approved_plan,known_ids=known_ids)
    check_runs(plan["city_to_cny"],plan["cny_to_stt"],len(plan["stt_ids"]))
    return plan


def verify_profile(profile,source,candidate):
    result=verify(profile,source,candidate)
    reports={}
    with zipfile.ZipFile(io.BytesIO(source)) as h6, zipfile.ZipFile(io.BytesIO(candidate)) as h7:
        prior=json.loads(h6.read("H6-MANIFEST.json"))
        cty=decode_zip1(h6.read(prior["resources"]["CTY"]["path"]))[0]
        for name,data in json.loads(h7.read("H7-MANIFEST.json"))["controls"].items():
            parts={k:h7.read(v["path"]) for k,v in data["fields"].items()}
            links=trace(cty,CTY_SHA[profile],parts)
            cny_refs=[stt for _,stt in struct.iter_unpack("<HH",parts["cny_self_stt_le16_pairs"])]
            reports[name]=check_runs([row[1] for row in links],cny_refs,len(parts["stt_self_le16"])//2)
    return {**result,"decoded_run_checks":reports}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("profile",choices=PINS)
    p.add_argument("h6",type=Path)
    p.add_argument("h7",type=Path)
    a=p.parse_args()
    try:
        with a.h6.open("rb") as i, a.h7.open("rb") as o:
            print(json.dumps(verify_profile(a.profile,i.read(MAX+1),o.read(MAX+1)),sort_keys=True,indent=2))
    except (OSError,ValueError,KeyError,TypeError,zipfile.BadZipFile) as exc:
        p.exit(2,f"H12 verification: {exc}\n")
