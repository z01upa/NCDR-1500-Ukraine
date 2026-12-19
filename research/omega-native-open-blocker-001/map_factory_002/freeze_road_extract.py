#!/usr/bin/env python3
"""Freeze the analytic road subset of a public OSM map API response.
Never copy contributor information, arbitrary tags, or non-road POIs.
"""
import argparse
from pathlib import Path
import xml.etree.ElementTree as ET
from hashlib import sha256

ROADS=set('motorway trunk primary secondary tertiary residential living_street unclassified service road motorway_link trunk_link primary_link secondary_link tertiary_link'.split())
def require(ok,s):
    if not ok: raise ValueError(s)
def freeze(raw):
    require(not any(m in raw.upper() for m in (b'<!DOCTYPE',b'<!ENTITY')),'unsupported XML')
    r=ET.fromstring(raw)
    require(r.tag=='osm' and r.find('remark') is None,'not a complete map response')
    allnodes={n.attrib['id']:n for n in r.findall('node')}
    require(len(allnodes)==len(r.findall('node')),'duplicate source nodes')
    ways=[];ids=set();refs=set()
    for w in r.findall('way'):
        tags={t.attrib['k']:t.attrib['v'] for t in w.findall('tag')}
        if tags.get('highway') not in ROADS or tags.get('area')=='yes':continue
        k=w.attrib['id'];require(k not in ids,'duplicate source ways');ids.add(k)
        rr=[n.attrib['ref'] for n in w.findall('nd')]
        require(len(rr)>=2 and set(rr)<=allnodes.keys(),'incomplete road')
        ways.append((w,rr,tags));refs.update(rr)
    require(bool(ways),'no supported roads')
    out=ET.Element('osm',dict(version='0.6',generator='MAP FACTORY 002 public road control',
      attribution='OpenStreetMap contributors',license='https://opendatacommons.org/licenses/odbl/1-0/'))
    out.append(ET.Comment('Original map response SHA-256 '+sha256(raw).hexdigest()+'; geometry only; not H26.'))
    for k in sorted(refs,key=int):
        n=allnodes[k]
        ET.SubElement(out,'node',{a:n.attrib[a] for a in ('id','version','lat','lon')})
    for w,rr,tags in sorted(ways,key=lambda item:int(item[0].attrib['id'])):
        a=ET.SubElement(out,'way',{k:w.attrib[k] for k in ('id','version')})
        for ref in rr: ET.SubElement(a,'nd',{'ref':ref})
        for k in ('highway','name'):
            if k in tags: ET.SubElement(a,'tag',{'k':k,'v':tags[k]})
    ET.indent(out)
    return ET.tostring(out,'utf-8',xml_declaration=True)+b'\n'
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('response',type=Path);p.add_argument('extract',type=Path)
    a=p.parse_args()
    raw=freeze(a.response.read_bytes())
    with a.extract.open('xb') as f:f.write(raw)
