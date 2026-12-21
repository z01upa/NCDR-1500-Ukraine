"""Independent, physical S0/S2 + S5-span versus FEA zero-level multiset check. No S4/turn or full MP0 is inferred."""
from collections import Counter
from contextlib import closing
import argparse, hashlib, json, sqlite3, struct, sys
from pathlib import Path
import multiscale_029 as ms
def compare(repo,geo,spans,span_sha,fea,fea_sha):
    r=ms.setup(repo);sys.path.insert(0,str(r/'map_factory_002'))
    from h26_metric_readback import xy_section
    connect=lambda p:sqlite3.connect(Path(p).resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
    need=ms.need;need(ms.pin(spans)==span_sha,'wrong physical span edition')
    actual=Counter();ng=0;nh=0;tot=0;held=Counter();origin=ms.pin(geo)
    with closing(connect(spans)) as p,closing(connect(geo)) as g:
        meta=dict(p.execute('select * from meta'));prof=dict(g.execute('select * from meta'))['profile']
        need(meta['geometry']==origin and meta['profile']==prof and meta['scope']=='PARTIAL_NOT_MP0_NON_DRIVABLE','wrong source or scope')
        for pi,n0,n2,s0,s2,span,types in p.execute('select parcel,n0,n2,s0,s2,span5,typebits from pages order by parcel'):
            pts=[xy_section(s0,n0,False),xy_section(s2,n2,True) if n2 else []]
            for (u,v,stored),(typ,) in zip(struct.iter_unpack('<HHI',span),struct.iter_unpack('<H',types),strict=True):
                a=typ>>12&1;b=typ>>13&1
                need(typ==4096*a+8192*b and stored>0,'undefined physical fields');tot+=1
                if a:continue # Remote origin occurs on the second parcel copy, not on a distinct logical edge.
                first,last=pts[0][u],pts[b][v];need(first!=last,'collapsed drawable segment');actual[(*first,*last)]+=1;ng+=1
        for k,why in p.execute('select key,reason from holds'):
            x,y,u,v=g.execute('select ax,ay,bx,by from segments where key=?',(k,)).fetchone();z=tuple(map(ms.steps,(x,y,u,v)))
            if why=='COLLAPSED_E5_KEEP_LOGICAL':need(z[:2]==z[2:],'wrong E5 hold')
            elif why=='HOLD_DISTINCT_FOREIGN_IDS_AT_ONE_S2_XY':
                need(z[:2]!=z[2:],'not a drawable local shape');actual[z]+=1;nh+=1
            else:raise ValueError('unqualified hold')
            held[why]+=1
    with ms.reader(repo,fea,fea_sha) as (fr,lev,h):
        seen=Counter(tuple(coords) for _,coords,_ in ms.records(fr,lev,0,50))
    need(actual==seen,'physical spans + explicit graphic-only holds differ from actual FEA')
    d=hashlib.sha256()
    for coords,num in sorted(actual.items()):d.update(struct.pack('>4iI',*coords,num))
    return dict(profile=prof,geometry_sha256=origin,span_sha256=span_sha,fea_sha256=fea_sha,layout=meta['layout'],physical_partial_s5_spans=tot,drawable_deduplicated_owner_spans=ng,local_draw_only_without_s2_identity=nh,withheld_by_reason=held,physical_type20_records=sum(seen.values()),logical_graphic_multiset_sha256=d.hexdigest(),native_transitions=0,road_permissions=0)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('repo','geo','spans','span_sha','fea','fea_sha'):p.add_argument(n)
    print(json.dumps(compare(**vars(p.parse_args())),sort_keys=True,indent=2))
