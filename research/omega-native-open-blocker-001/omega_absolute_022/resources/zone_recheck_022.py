"""Fresh read-only original ten ordinary name selectors; no authored CFG."""
import argparse, hashlib, json, sys
from pathlib import Path
from address_source_022 import canon,need,hx
T=Path("research/omega-native-open-blocker-001")
def replay(base,base20,original):
    sys.path.insert(0,str(base20/T/"omega_absolute_019/resources"))
    from zone_dependency_019 import run
    raw=(base/T/"omega_absolute_021/resources/RESOURCE-FACTORY-021.RECEIPT.json").read_bytes()
    need(hx(raw)=="f9b505383e9d79756fc739897b2d92da0da1581e3eefc03dd36096df99e5ed1d","wrong reference")
    z=run(base20,original)
    need(z==json.loads(raw)["original_ordinary_zone"],"fresh offline original differs")
    return {"evidence":"fresh ordinary read-only pinned original matched full historical role receipt",
        "matches":z["physical_matches"],"file_roles":sorted(z["file_selector_roles"]),
        "media_namespaces_agree":z["media_namespaces_agree"],"original_iso_sha256":z["original_iso_sha256"],
        "zone_sha256":z["original_zone_sha256"],"equal_to_omega021_ordinary":True,
        "live_absence_proven":False,"author_zone_written":False}
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for a in ("base","base20","original"):p.add_argument(a,type=Path)
    a=p.parse_args();print(canon(replay(a.base,a.base20,a.original)).decode(),end="")
