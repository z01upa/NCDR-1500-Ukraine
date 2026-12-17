#!/usr/bin/env python3
"""Public automobile reference, not a live road-safety or NCDR check."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import subprocess

BASE = "https://routing.openstreetmap.de/routed-car/route/v1/driving/"
DEFAULT = [(36.2304, 49.9935), (35.0462, 48.4647), (33.3926, 47.9105)]

def point(s):
    x,y=map(float,s.split(","))
    if not -180<=x<=180 or not -90<=y<=90:
        raise ValueError("invalid longitude,latitude")
    return x,y

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--points", nargs="+", type=point, default=DEFAULT, metavar="LON,LAT")
    p.add_argument("--out", type=Path, required=True)
    a=p.parse_args()
    if len(a.points) not in (2,3):p.error("supply 2 or 3 public reference points")
    url=BASE+";".join(f"{x},{y}" for x,y in a.points)+"?alternatives=2&overview=full&geometries=geojson&steps=false"
    raw=subprocess.check_output(["/usr/bin/curl","-fsS","--max-time","25","--max-filesize","8000000",url])
    if len(raw)>8_000_000: raise ValueError("oversized response")
    d=json.loads(raw)
    if d["code"]!="Ok" or len(d["waypoints"])!=len(a.points) or not d["routes"]:
        raise ValueError("no valid route")
    summaries=[]
    for route in d["routes"]:
        geometry=route["geometry"]
        if geometry["type"]!="LineString" or len(route["legs"])!=len(a.points)-1:
            raise ValueError("unexpected geometry or waypoint order")
        pts=geometry["coordinates"]
        if len(pts)<2 or any(not -180<=x<=180 or not -90<=y<=90 for x,y in pts):
            raise ValueError("bad coordinates")
        ds=[leg["distance"] for leg in route["legs"]]
        if not all(math.isfinite(v) and v>0 for v in ds) or abs(sum(ds)-route["distance"])>2:
            raise ValueError("distance accounting differs")
        summaries.append(dict(meters=route["distance"],seconds=route["duration"],points=len(pts),leg_meters=ds))
    meta=dict(source=url,retrieved_utc=datetime.now(timezone.utc).isoformat(),data_version=d.get("data_version"),
              requested_lon_lat=a.points,snapped_waypoints=d["waypoints"],routes=summaries,sha256=hashlib.sha256(raw).hexdigest(),
              attribution="© OpenStreetMap contributors, ODbL; Routing via OSRM / FOSSGIS",
              limitations="Reference only; road access, real-time closures and safety not verified. No OEM execution.")
    a.out.mkdir(parents=True,exist_ok=True)
    (a.out/"raw.json").write_bytes(raw)
    (a.out/"report.json").write_text(json.dumps(meta,ensure_ascii=False,indent=2)+"\n")
    print(json.dumps(meta,ensure_ascii=False))
if __name__=="__main__":main()
