"""Assemble the nine supported physical address/search roles and TYP for one MP0.

Fictional laboratory transaction only. MP0 and FEA belong to separate recipes.
No ZONE.CFG is synthesized or treated as optional and no release output exists.
"""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from author_search_018 import compile_search,wrap_zip1
from search_read_018 import NAMES,ROLES as SEARCH,legacy,need,read_search,sha,unpack_physical

BASE17 = "712d4f60d86d3ce3b36453929fe5386ffc755605"
ROOT = "research/omega-native-open-blocker-001"
SIX = frozenset(("CTY","RD","TYP","PDX","IOF","IL"))
NINE = (SIX|SEARCH)-{"TYP"}
TWELVE = frozenset(("MP0","RT","FEA","PDX","RD","CTY","RL","IOF","IL","CT","CL","ZONE.CFG"))
FILENAMES = {**NAMES, **{r:f"{r}.NON_DRIVABLE.zip1" for r in SIX-{"RD"}},
             "RD":"RD.NON_DRIVABLE.logical"}


def verify(road,wires):
    """Independent decoding of all nine role files against the common graph."""
    r=legacy()
    need(set(wires)==SIX|SEARCH, "incomplete actual address/search role set")
    old={k:wires[k] for k in SIX}
    old["CTY"], blocks=unpack_physical(wires["CTY"])
    need(blocks>0, "CTY physical ZIP1 absent")
    dec=r.decode(road,old)
    d=dec["logical"]
    q=read_search(road,d["RD"],d["CTY"],{k:wires[k] for k in SEARCH},d["TYP"])
    return dec,q


def compile_pack(base16,road):
    """Create complete nine-role lab pack on the pinned coauthored source fixture."""
    import author_pack_017 as a
    r=legacy()
    bd,_=a.build(base16,road)
    compiled={k:bd[r.FILES[k]] for k in SIX}
    ct=compiled["CTY"]
    typ,_=unpack_physical(compiled["TYP"])
    search=compile_search(road,compiled["RD"],ct,typ)
    wires={**compiled, **search, "CTY":wrap_zip1(ct)}
    decoded,index=verify(road,wires)
    intent,_=a.fixture()
    r.verify_intent(decoded,r.parse(intent))
    return wires,decoded,index


def dataset(road):
    """Explicit release accounting; do not count FEA or MP0 just for an address build."""
    need("edition_sha256" in road and "revision_sha256" in road, "exact road identity required")
    return {r: ("actual laboratory bytes, not OEM accepted" if r in NINE else
           "held: ordinary modes on original only; author requirement unresolved" if r=="ZONE.CFG" else
           "separate dependency, not emitted by address/search stage") for r in sorted(TWELVE)}


def proof(road,wires,dec,index):
    r=legacy()
    d=dec["logical"]
    physical={k:dict(file=FILENAMES[k],bytes=len(v),sha256=sha(v),
        logical_sha256=sha(index.logical[k] if k in SEARCH else d[k]))
        for k,v in sorted(wires.items())}
    return dict(schema="omega018-unified-address-search-v1",base_commit=BASE17,
        status="BLOCKER 001 / NO_GO",edition_sha256=road["edition_sha256"],
        revision_sha256=road["revision_sha256"],roles=dataset(road),
        twelve_role_emitted_count=len(NINE),
        companion_typ="actual independent physical ZIP1, not a twelfth role",
        by_role=physical,search=index.receipt,pdx_rows=dec["pdx"]["rows"],
        s8_rows=len(dec["s8"]),iof_explicit_owners=len(dec["corners"]),
        il_directed_rows=sum(map(len,dec["corners"].values())),planned_release=False,
        real_address_claims=0,iso_created=False,accepted_gates=[])


def save(out,wires,p):
    need(out.name.endswith(".NON_DRIVABLE") and out.parent.is_dir() and not out.parent.is_symlink()
         and not out.exists() and not out.is_symlink(),"fresh .NON_DRIVABLE address directory required")
    need(set(wires)==SIX|SEARCH, "partial address pack not emitted")
    st=Path(tempfile.mkdtemp(dir=out.parent,prefix=".resource18-"))
    try:
        for role,buf in wires.items():
            name=FILENAMES[role]
            with (st/name).open("xb") as f:
                f.write(buf)
            need((st/name).read_bytes()==buf,"address resource write readback mismatch")
        (st/"RESOURCE-PACK-018.json").write_bytes(legacy().encode(p))
        need(not out.exists() and not out.is_symlink(),"destination appeared during staging")
        st.rename(out)
    finally:
        if st.exists():
            shutil.rmtree(st)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for x in ("base17","base16","road-profile","output"):
        ap.add_argument("--"+x,required=True,type=Path)
    a=ap.parse_args()
    try:
        need(a.output.name.endswith(".NON_DRIVABLE") and not a.output.exists(),
             "fresh .NON_DRIVABLE address output required")
        need(subprocess.check_output(["git","-C",str(a.base17),"rev-parse","HEAD"],text=True
                                     ).strip()==BASE17,"requires exact checked-out base17")
        sys.path[:0]=[str(a.base17/ROOT/"omega_absolute_017"/"resources"),
                       str(Path(__file__).resolve().parents[1]/"road")]
        from mp0_container_018 import open_profile
        road=open_profile(a.road_profile,base17=a.base17)
        wires,dec,index=compile_pack(a.base16,road)
        p=proof(road,wires,dec,index)
        save(a.output,wires,p)
    except (ValueError,TypeError,KeyError,OSError,ImportError,subprocess.SubprocessError) as outer:
        ap.exit(2,"resource pack held: "+str(outer)+"\n")
    sys.stdout.buffer.write(legacy().encode(p))


if __name__=="__main__":
    main()
