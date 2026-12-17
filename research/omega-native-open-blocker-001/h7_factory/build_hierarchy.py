"""Build detached city-hierarchy lab controls from a specific H6 profile."""
import argparse
import io
import json
from pathlib import Path
import zipfile

from city_hierarchy import compile_hierarchy, digest
from h5_verify import decode_zip1
from read_hierarchy import trace

PINS={
    "kharkiv": "fb7cf48803bdf46e1b896495904842e889693e57408d590c742b90b4c0e2ac1d",
    "greater": "b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c",
}
MAX=8*1024*1024
CTY_SHA={
    "kharkiv":"82be58307fa5a3a3591344a8a76401c8e241cffad3d5a75945aa53328c95a195",
    "greater":"4705928cf468a44073f344da8a5ac8ddecc243183f3d4a0c0f5becd1fa7a40b3",
}
# Alternative explicit controls: closed internally, neither asserted as stock grouping.
CONTROLS={
    "kharkiv":{"single_city":((0,),(0,),(b"KHARKIVSKA HROMADA",),(b"KHARKIVSKA OBLAST",))},
    "greater":{
        "shared_stt_distinct_cny":((0,1),(0,0),(b"KHARKIVSKA HROMADA",b"PISOCHYNSKA HROMADA"),(b"KHARKIVSKA OBLAST",)),
        "separate_stt_distinct_cny":((0,1),(0,1),(b"KHARKIVSKA HROMADA",b"PISOCHYNSKA HROMADA"),(b"KHARKIVSKA HROMADA",b"PISOCHYNSKA HROMADA")),
    },
}


def build(profile, h6):
    if profile not in PINS or type(h6) is not bytes or len(h6)>MAX or digest(h6)!=PINS[profile]:
        raise ValueError("wrong pinned H6 archive for selected profile")
    with zipfile.ZipFile(io.BytesIO(h6)) as z:
        prior=json.loads(z.read("H6-MANIFEST.json"))
        row=prior["resources"]["CTY"]
        wrapped=z.read(row["path"])
        if prior["profile"]!=profile or prior["release"]!="NO_GO" or prior["native_accepted"]:
            raise ValueError("invalid H6 lab receipt")
        if digest(wrapped)!=row["output_sha256"]:
            raise ValueError("invalid H6 CTY physical hash")
    cty=decode_zip1(wrapped)[0]
    expected=CTY_SHA[profile]
    if digest(cty)!=expected or row["output_logical_sha256"]!=expected:
        raise ValueError("invalid H6 CTY logical hash")

    payloads={}
    controls={}
    for name,(city_to_cny,cny_to_stt,cny_labels,stt_labels) in CONTROLS[profile].items():
        spans=compile_hierarchy(cty,expected_cty_sha256=expected,city_to_cny=city_to_cny,cny_to_stt=cny_to_stt,
                                cny_labels=cny_labels,stt_labels=stt_labels)
        links=trace(cty,expected,spans)
        if tuple((i,j,cny_to_stt[j],cny_labels[j].decode("ascii"),stt_labels[cny_to_stt[j]].decode("ascii"))
                 for i,j in enumerate(city_to_cny))!=links:
            raise ValueError("independent hierarchy readback mismatch")
        mapping={"city_to_cny":city_to_cny,"cny_to_stt":cny_to_stt,
                 "cny_labels":[x.decode("ascii") for x in cny_labels],
                 "stt_labels":[x.decode("ascii") for x in stt_labels],"cty_sha256":expected}
        controls[name]={"explicit_lab_hypothesis":True,"links":links,"fields":{},
                        "plan":mapping,"plan_sha256":digest(json.dumps(mapping,sort_keys=True,
                            separators=(",",":")).encode())}
        for part,value in spans.items():
            path=f"H7-{name}.{part}.fragment"
            payloads[path]=value
            controls[name]["fields"][part]={"path":path,"sha256":digest(value),"bytes":len(value)}

    manifest={
        "profile":profile,"release":"NO_GO","native_accepted":False,"drivable":False,
        "scope":"DETACHED_HIERARCHY_FIELDS_ONLY",
        "input_h6_sha256":digest(h6),"input_cty_sha256":expected,
        "cty_bytes_unchanged":True,"cty_source_path":row["path"],"active_configuration":False,
        "does_not_publish_complete_resources":True,"controls":controls,
        "geography_sources": ["https://decentralization.gov.ua/en/newgromada/4688",
                              "https://decentralization.gov.ua/en/newgromada/4680"],
        "not_an_oem_group_selection_rule":True,
        "stock_catalog_coverage":prior["stock_catalog_coverage"],"attribution":prior["attribution"],
    }
    payloads["H7-MANIFEST.json"]=(json.dumps(manifest,indent=2,sort_keys=True)+"\n").encode()
    output=io.BytesIO()
    with zipfile.ZipFile(output,"w",compression=zipfile.ZIP_STORED) as z:
        for path,value in sorted(payloads.items()):
            spec=zipfile.ZipInfo(path,(1980,1,1,0,0,0))
            spec.create_system=3
            spec.external_attr=0o100644<<16
            z.writestr(spec,value)
    return output.getvalue()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile",choices=PINS)
    parser.add_argument("h6",type=Path)
    parser.add_argument("output",type=Path)
    argv=parser.parse_args()
    try:
        if not argv.output.name.endswith(".NON_DRIVABLE.zip"):
            raise ValueError("output must end with .NON_DRIVABLE.zip")
        with argv.h6.open("rb") as source:
            data=build(argv.profile, source.read(MAX+1))
        with argv.output.open("xb") as output:
            output.write(data)
        print(digest(data))
    except (OSError,ValueError,zipfile.BadZipFile,KeyError) as exc:
        parser.exit(2,f"H7 lab: {exc}\n")


if __name__=="__main__":
    main()
