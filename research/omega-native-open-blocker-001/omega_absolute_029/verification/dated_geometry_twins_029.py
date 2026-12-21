"""Audit two neutral geographic layouts without calling the authoring reader."""
from argparse import ArgumentParser
from contextlib import closing
from hashlib import file_digest
from pathlib import Path
import json
import sqlite3

PROFILES = ("pisochyn", "kharkiv", "dnipro", "kryvyi-rih", "multiregion-windows")
TABLES = ("segments", "ways", "points", "parcels", "restrictions", "members",
          "policies", "issues")
WINDOWS = "10637d1d2c66cf2f01afc09493dc42e4c4e44341fbaabc51d0d3045885291552"
INDEX = "575fe1fdd39a324651fca57c2cdee36bd91df76bfd03e1bb1a28f9ff9948d68d"


def digest(p):
    with p.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def audit(base, work):
    book = json.loads((base / "research/omega-native-open-blocker-001/omega_absolute_025/geometry/REGIONAL-BUILD-RECEIPTS.json").read_bytes())
    rows = {}
    for name in PROFILES:
        a, b = (work / f"{name}-{k}.sqlite" for k in ("a", "b"))
        sa, sb = digest(a), digest(b)
        require(sa in {v["sqlite_sha256"] for v in book[name]["runs"]}, "source edition A differs: " + name)
        require(sa != sb, "layouts have identical bytes")
        with closing(sqlite3.connect(a.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            db.execute("ATTACH DATABASE ? AS twin", (b.resolve().as_uri() + "?mode=ro&immutable=1",))
            for schema, layout in (("main", "xy"), ("twin", "xy-reverse")):
                m = dict(db.execute("SELECT k,v FROM " + schema + ".meta"))
                require((m.get("profile"),m.get("source_sha256"),m.get("source_index_sha256"),m.get("layout")) == (name,WINDOWS,INDEX,layout), "wrong pin or layout: " + name)
            for table, projection in [(t,"*") for t in TABLES] + [("physical","parcel,key,copy")]:
                for x,y in (("main","twin"),("twin","main")):
                    require(db.execute(f"SELECT {projection} FROM {x}.{table} EXCEPT SELECT {projection} FROM {y}.{table} LIMIT 1").fetchone() is None, "logical rows differ: " + table)
                require(db.execute(f"SELECT (SELECT count(*) FROM main.{table})=(SELECT count(*) FROM twin.{table})").fetchone() == (1,), "duplicate/cardinality drift")
            slots = db.execute("SELECT count(*),sum(a.slot<>b.slot) FROM main.physical a JOIN twin.physical b USING(parcel,key,copy)").fetchone()
            counts = {t: db.execute("SELECT count(*) FROM main."+t).fetchone()[0] for t in TABLES}
            rows[name] = {"layout_a_sha256":sa, "layout_b_sha256":sb,
                          "logical_tables_equal": True, "counts":counts,
                          "same_copy_memberships": slots[0], "changed_neutral_slots":slots[1],
                          "sqlite_bytes": [a.stat().st_size,b.stat().st_size],
                          "native_edge_identity_proven":False}
    return {"schema":"omega029/independent-neutral-layout-audit/1","profiles":rows,
            "scope":"exact neutral typed inputs, not a complete MP0 or OEM permission"}


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("base", type=Path); p.add_argument("work", type=Path)
    a = p.parse_args()
    print(json.dumps(audit(a.base,a.work),indent=2,sort_keys=True))
