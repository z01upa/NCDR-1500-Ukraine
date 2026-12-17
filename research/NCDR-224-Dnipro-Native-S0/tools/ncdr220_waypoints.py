#!/usr/bin/env python3
"""Export public benchmark waypoints, never a fixed itinerary or a driving track."""
import argparse
import json
import math
from pathlib import Path
import xml.etree.ElementTree as ET

NAMES=("Харків · орієнтир","Дніпро · орієнтир","Кривий Ріг · орієнтир")
NS="http://www.topografix.com/GPX/1/1"

def build(points):
    if len(points)!=3:raise ValueError("expected three public benchmarks")
    g=ET.Element("gpx",xmlns=NS,version="1.1",creator="NCDR-220 public benchmark")
    for label,(x,y) in zip(NAMES,points):
        if not math.isfinite(x) or not math.isfinite(y) or not -180<=x<=180 or not -90<=y<=90:
            raise ValueError("bad benchmark coordinate")
        w=ET.SubElement(g,"wpt",lat=str(y),lon=str(x))
        ET.SubElement(w,"name").text=label
        ET.SubElement(w,"desc").text="Публічна контрольна точка центру міста. Замініть фактичною зупинкою; це не адреса чи готовий маршрут."
    return ET.tostring(g,encoding="UTF-8",xml_declaration=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--report",type=Path,required=True);p.add_argument("--out",type=Path,required=True)
    a=p.parse_args();a.out.write_bytes(build(json.loads(a.report.read_text())["requested_lon_lat"]))
