"""Independent authored H26 integration with the O29 graphics compiler's new physical FEA.
Every search result is now found via physical query, without either producer's sidecars.
"""
from pathlib import Path
import argparse,json,resource,struct,tempfile,time
from cross_resource_session_029 import CrossResourceSession,KINDS,at,term,need,modules,h
from verify_cross_029 import sha,PINS,enc
O29FEA='c7126294ae1cc326fc85b824c9cd34d16a335b8a303ef10f1a6c9dc44a582101'
TYP_PINS={'a':'f9e49e31eb07201e3be42d907c2e115ed3c945194771a2fbae030315fefaec22','b':'b4193ca4d6a25d038785a1d8b7eb0d0cb33ee2f2637fecd367ce8bb114bac923'}
def test(base,bundles,fea,pin,typ_dir):
    need(sha(fea)==pin==O29FEA,'new FEA differs from independently supplied O29 graphics pin')
    v,_=modules(base);reg=v.baseline(base);rows=[]
    for l,n in zip('ab',PINS):
        start=time.perf_counter()
        with reg.Bundle(base,bundles/l/'bundle.NON_DRIVABLE',n) as old,tempfile.TemporaryDirectory() as _tmp:
            tmp=Path(_tmp);mem={}
            for k in [*KINDS,'MP0']:
                with old.open(k) as f,(tmp/k).open('xb') as out:
                    while data:=f.read(65536):out.write(data)
                side=old.bind(k);mem[k]=(tmp/k,side.size,side.sha256)
            mem['FEA']=(fea,fea.stat().st_size,pin);dest=tmp/'integrated.NON_DRIVABLE'
            typ=typ_dir/('h26-'+l+'.NON_DRIVABLE.zip1');mem['TYP']=(typ,typ.stat().st_size,TYP_PINS[l])
            ep=reg.pack(base,dest,old.profile,old.geometry_sha256,old.layout,mem)
            with reg.Bundle(base,dest,ep) as b,CrossResourceSession(base,v.Provider(b)) as s:
                hh=__import__('hashlib').sha256();names=[term(at(s.files['CTY'],94+178*i+34,76)).decode() for i in range(s.count['CTY'])];edges=anchors=strokes=0;max_per_name=0
                for i in range(s.count['RD']):
                    cid,nt=struct.unpack('<I20x36s',at(s.files['RD'],94+60*i,60));street=term(nt).decode();q=s.find(names[cid],street)
                    need(q['match']['rd']==i,'unreachable RD from physical trie');es=q['edges'];an=q['fea']['label_witnesses'];st=q['fea']['geometry_witnesses']
                    edges+=len(es);anchors+=len(an);strokes+=len(st);max_per_name=max(max_per_name,len(es))
                    hh.update(enc([cid,street,i,es,an,st]))
                # Independent coarse-cell read from a freshly opened member; no Atlas context, no re-render or invented selector.
                cells=recs=boundary_starts=0;hd=__import__('hashlib').sha256()
                for ix,(_,_,_,count) in enumerate(s.fea.layers[3]):
                    if count==0:continue
                    cells+=1;body=s.fea.cell(3,ix);need(len(body)==30*count,'not type190-sized')
                    for t,f,sub,c,x,y,mask,p,u,w,dx,dy in struct.iter_unpack('>BBHiiiBBiihh',body):
                        ox,oy,ex,ey,sx,sy,nx,ny=s.grids[3];left=ox+(ix%nx)*sx;bottom=oy+(ix//nx)*sy
                        # Historical closed-rectangle clipping allows a first point on upper/right boundary of its cell.
                        need((t,f,sub,c,mask,p,x,y)==(190,2,1025,2,4,0,u,w) and (dx or dy) and all(left<=a<=left+sx and bottom<=b<=bottom+sy for a,b in ((x,y),(x+dx,y+dy))),'unexpected clipped coarse geometry')
                        boundary_starts+=int(x==left+sx or y==bottom+sy)
                    recs+=count;hd.update(struct.pack('>I',ix)+body)
                need(edges==44204 and anchors>=2976 and (cells,recs)==(43,6383),'incomplete integration')
                rows.append(dict(typ_suffix_zero_checked=s.literal_typ,typ_sha256=TYP_PINS[l],closed_cell_upper_right_boundary_starts=boundary_starts,layout=l,physical_edition_pin=ep,raw_pack_bytes=(dest/'DATA.PACK').stat().st_size,civic_queries=s.count['RD'],s7_s5_ends_read=2*edges,s7_s5_edges=edges,level0_matching_geometry_occurrences=strokes,level1_matching_label_occurrences=anchors,max_named_edges_per_road=max_per_name,coarse_nonempty_cells=cells,coarse_type190_read=recs,coarse_wire_sha256=hd.hexdigest(),logical_query_evidence_sha256=hh.hexdigest(),elapsed_seconds=round(time.perf_counter()-start,3),process_peak_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss))
    need(rows[0]['logical_query_evidence_sha256']==rows[1]['logical_query_evidence_sha256'],'new integrated editions differ logically')
    return dict(schema='omega029/host/full-physical-lookup/1',scope='Private packed edition, replacing H26 O28 FEA with O29 LAB physical FEA; no sidecar, no neutral coordinates, no original identities, no permissions or native promotion. Duplicate congruent graphic witnesses are not unique owners.',fea_sha256=pin,results=rows,native=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('base','historical_pass','new_fea','expected_sha256','typ_directory'):p.add_argument(n)
    a=p.parse_args();print(json.dumps(test(Path(a.base),Path(a.historical_pass),Path(a.new_fea),a.expected_sha256,Path(a.typ_directory)),indent=2,sort_keys=True))
