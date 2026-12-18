"""Generate detached H9 controls from the frozen H8 source geography ledger."""
from hashlib import sha256
import json
from pathlib import Path

from author_geo import compile_plan,fingerprint

GEO_SHA="e376b421bf047e6b7aa7d6d28c1964c8700cb466d53aea1f4628071aa2480ed8"
CTY={
    "kharkiv":"82be58307fa5a3a3591344a8a76401c8e241cffad3d5a75945aa53328c95a195",
    "greater":"4705928cf468a44073f344da8a5ac8ddecc243183f3d4a0c0f5becd1fa7a40b3",
}


def build(ledger):
    if sha256(ledger).hexdigest()!=GEO_SHA:
        raise ValueError("wrong H8 source geography ledger")
    places=json.loads(ledger)["settlements"]
    controls={}
    for profile,names,level in (
        ("kharkiv",("KHARKIV",),"oblast"),
        ("greater",("KHARKIV","PISOCHYN"),"oblast"),
        ("greater",("KHARKIV","PISOCHYN"),"hromada"),
    ):
        rows=[places[k] for k in names]
        key=f"{profile}:{level}"
        spec={"edition":key,"cty_sha256":CTY[profile],"city_ids":[r["settlement"] for r in rows],
              "cny_for_city":{r["settlement"]:r["hromada"] for r in rows},
              "stt_for_cny":{r["hromada"]:r[level] for r in rows}}
        # The policy is explicit here. The digest identifies this authored
        # graph, not a Siemens approval or proof of a native model.
        controls[key]=compile_plan(spec,approved_plan=fingerprint(spec),
            known_ids={r[k] for r in rows for k in ("settlement","hromada","raion","oblast")})
    return {"geo_sha256":GEO_SHA,"preferred_lab_control":"greater:oblast","controls":controls}


if __name__=="__main__":
    ledger=Path(__file__).resolve().parents[1]/"h8_factory"/"AUTHOR-GEOGRAPHY.json"
    print(json.dumps(build(ledger.read_bytes()),indent=2,sort_keys=True))
