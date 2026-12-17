"""Check a detached H7 lab package against its exact reviewed H6 input."""
import argparse
import io
import json
from pathlib import Path
import zipfile

from build_hierarchy import CONTROLS, CTY_SHA, MAX, PINS
from h5_verify import decode_zip1
from hashlib import sha256
from read_hierarchy import trace


def digest(data):
    return sha256(data).hexdigest()


def require(check,message):
    if not check:
        raise ValueError(message)


def verify(profile, source, candidate):
    require(profile in PINS and len(source)<=MAX and digest(source)==PINS[profile],"wrong H6 archive")
    require(len(candidate)<=MAX,"oversize H7 archive")
    with zipfile.ZipFile(io.BytesIO(source)) as h6, zipfile.ZipFile(io.BytesIO(candidate)) as h7:
        files=h7.infolist()
        names={x.filename for x in files}
        require(len(names)==len(files) and len(names)<=30 and
                sum(x.file_size for x in files)<=MAX and
                all(not x.is_dir() and x.compress_type==zipfile.ZIP_STORED for x in files),
                "H7 archive member bounds/inventory")
        m=json.loads(h7.read("H7-MANIFEST.json"))
        prior=json.loads(h6.read("H6-MANIFEST.json"))
        cty_path=prior["resources"]["CTY"]["path"]
        cty=decode_zip1(h6.read(cty_path))[0]
        require(digest(cty)==CTY_SHA[profile] and m["input_cty_sha256"]==CTY_SHA[profile] and
                m["input_h6_sha256"]==PINS[profile] and m["profile"]==profile and m["cty_source_path"]==cty_path,
                "H7 does not bind to reviewed H6 CTY")
        require(m["release"]=="NO_GO" and m["native_accepted"] is False and m["drivable"] is False and
                m["active_configuration"] is False and m["stock_catalog_coverage"]==prior["stock_catalog_coverage"],
                "incorrect H7 acceptance or catalog claims")
        require(set(m["controls"])==set(CONTROLS[profile]),"unexpected H7 control names")
        expected_names={"H7-MANIFEST.json"}
        for name,(refs,joins,cny,stt) in CONTROLS[profile].items():
            row=m["controls"][name]
            plan={"city_to_cny":list(refs),"cny_to_stt":list(joins),
                  "cny_labels":[x.decode("ascii") for x in cny],"stt_labels":[x.decode("ascii") for x in stt],
                  "cty_sha256":CTY_SHA[profile]}
            require(row["explicit_lab_hypothesis"] is True and row["plan"]==plan and
                    row["plan_sha256"]==digest(json.dumps(plan,sort_keys=True,separators=(",",":")).encode()),
                    "changed explicit hypothesis")
            spans={}
            for key,span in row["fields"].items():
                path=f"H7-{name}.{key}.fragment"
                require(path==span["path"] and path not in expected_names,"unexpected fragment path")
                expected_names.add(path)
                spans[key]=h7.read(path)
                require(len(spans[key])==span["bytes"] and digest(spans[key])==span["sha256"],"fragment digest")
            actual=[list(x) for x in trace(cty,CTY_SHA[profile],spans)]
            expected=[[i,j,joins[j],plan["cny_labels"][j],plan["stt_labels"][joins[j]]] for i,j in enumerate(refs)]
            require(actual==expected==row["links"],"decoded chain does not implement pinned plan")
        require(names==expected_names,"unexpected H7 members")
        return {"profile":profile,"controls_verified":len(m["controls"]),"native_accepted":False,"release":"NO_GO"}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("profile",choices=PINS)
    p.add_argument("h6",type=Path)
    p.add_argument("h7",type=Path)
    a=p.parse_args()
    try:
        with a.h6.open("rb") as i,a.h7.open("rb") as o:
            print(json.dumps(verify(a.profile,i.read(MAX+1),o.read(MAX+1)),sort_keys=True))
    except (OSError,ValueError,KeyError,TypeError,zipfile.BadZipFile) as exc:
        p.exit(2,f"H7 verification: {exc}\n")


if __name__=="__main__":
    main()
