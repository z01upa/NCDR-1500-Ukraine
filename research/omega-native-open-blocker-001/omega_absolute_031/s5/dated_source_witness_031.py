"""Reopen exact dated OSM source, not just the pinned geometry SQLite: verify source way ordinals → typed endpoint identities → real O29 slots → emitted O31 shape-absent fields. No routes or XML records exported."""
import argparse,collections,hashlib,json,os,subprocess,tempfile,xml.etree.ElementTree as ET
from decimal import Decimal
from pathlib import Path
from dated_mp0_031 import fp,need,readonly
def inspect(src,geo,root,osmium,work):
    need(fp(src)=='10637d1d2c66cf2f01afc09493dc42e4c4e44341fbaabc51d0d3045885291552','need exact pinned dated four-window extract')
    out=[];wanted=set();geo_pin=fp(geo)
    with readonly(geo) as g:
        for lay in 'ab':
            old=root/f'3-{lay}-1-029.NON_DRIVABLE.sqlite'
            with readonly(old) as p:
                for k, in p.execute('select distinct key from slots'):
                    wanted.add(g.execute('select way_id from segments where key=?',(k,)).fetchone()[0])
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            dst=Path(tmp);ids=dst/'wayids';ids.write_text(''.join(f'w{x}\n' for x in sorted(wanted)));xml=dst/'actual.osm'
            subprocess.run([str(osmium),'getid','-r','-i',str(ids),'-o',str(xml),str(src)],check=True,env={**os.environ,'OSMIUM_POOL_THREADS':'1'})
            pts={};ways={}
            for _,node in ET.iterparse(xml,events=('end',)):
                if node.tag=='node':pts[int(node.attrib['id'])]=tuple(int(Decimal(node.attrib[k])*10**7) for k in ('lon','lat'));node.clear()
                if node.tag=='way':ways[int(node.attrib['id'])]=[int(x.attrib['ref']) for x in node.findall('nd')];node.clear()
            need(set(ways)==wanted,'not all requested ways in dated source')
        for lay in 'ab':
            old=root/f'3-{lay}-1-029.NON_DRIVABLE.sqlite';new=root/f'3-{lay}-1-031.NON_DRIVABLE.sqlite';counts=collections.Counter()
            with readonly(old) as p,readonly(new) as m:
                meta=dict(m.execute('select * from inputs'));need(meta['partial_sha256']==fp(old) and meta['source_geometry']==geo_pin,'wrong physical layout/generation')
                recs={}
                for tile,n0,n2,s0,s2,span,types in p.execute('select * from pages'):
                    mask,vals,nt,body=m.execute('select known_mask,known_values_le16,nS10,s10 from masked_s5_s10 where parcel=?',(tile,)).fetchone()
                    need(mask==0xb000 and nt==0 and len(body)==int.from_bytes(body,'little')==2,'directory not empty')
                    nodes={(d,ix):nid for d,ix,nid in p.execute('select foreign_bit,slot,node from nodes where parcel=?',(tile,))}
                    for slot,k in p.execute('select slot,key from slots where parcel=?',(tile,)):
                        wid,ordinal,a,b,ax,ay,bx,by=g.execute('select way_id,ordinal,a,b,ax,ay,bx,by from segments where key=?',(k,)).fetchone()
                        need(ways[wid][ordinal:ordinal+2]==[a,b] and pts[a]==(ax,ay) and pts[b]==(bx,by),'not consecutive source nodes or source coordinate disagreement')
                        v=int.from_bytes(vals[2*slot:2*slot+2],'little');need(not v&~0x3000,'unknown or unexpected shape bit')
                        left=int.from_bytes(span[8*slot:8*slot+2],'little');right=int.from_bytes(span[8*slot+2:8*slot+4],'little')
                        need(nodes[(v>>12&1,left)]==a and nodes[(v>>13&1,right)]==b,'S5 points to wrong actual source end')
                        need(k not in recs or recs[k]==(wid,ordinal,a,b),'inconsistent copy');recs[k]=(wid,ordinal,a,b);counts['physical_slots_checked']+=1
                counts.update(unique_logical_edges=len(recs),source_ways=len(wanted))
                logical=hashlib.sha256(json.dumps(sorted(recs.items()),separators=(',',':')).encode()).hexdigest()
                out.append(dict(layout=lay,counts=dict(counts),logical_sha256=logical,extension_sha256=fp(new)))
    need(out[0]['logical_sha256']==out[1]['logical_sha256'],'physical layouts not logically equivalent')
    return {'source_pbf_sha256':fp(src),'source_geometry_sha256':geo_pin,'source_provider':'© OpenStreetMap contributors; Geofabrik, snapshot 2026-12-19T21:20:56Z; ODbL 1.0','runs':out,'distinction':'Actual selective reread of snapshot OSM and both physical layouts. Independent of O25 SQLite author when verifying source way adjacency. Not a complete MP0, native S4, vehicle access or geographic corridor.'}
if __name__=='__main__':
    q=argparse.ArgumentParser()
    for arg in ('extract','geometry','staged','osmium','private_work','public_receipt'):q.add_argument(arg,type=Path)
    a=q.parse_args();a.public_receipt.write_text(json.dumps(inspect(a.extract,a.geometry,a.staged,a.osmium,a.private_work),sort_keys=True,indent=2)+'\n')
