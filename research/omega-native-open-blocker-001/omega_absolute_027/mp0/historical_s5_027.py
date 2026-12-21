"""Compare new detached fields with exact historical H26 typed crosswalk, including unnamed edges.
No stock/Siemens acceptance claim: the comparison target is strict, historical author H26.
"""
import argparse,collections,contextlib,json,os,struct,zipfile
from pathlib import Path
from scale_fields_027 import readonly,core,sha,must,verify,dump
from replica_fields_027 import attach
CROSS='1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7'
ARCH='a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36'
HMP='2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f'
def run(base,archive,geo,edition):
    import hashlib
    edition=Path(edition);n=core(base);verify(base,geo,edition)
    must(sha(archive)==ARCH,'wrong historical archive')
    with zipfile.ZipFile(archive) as z:raw=z.read('FINAL-CROSSWALK.private.json')
    must(hashlib.sha256(raw).hexdigest()==CROSS,'wrong crosswalk')
    rows=json.loads(raw)['records'];del raw
    hist=Path(base)/'research/omega-native-open-blocker-001/map_factory_002/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab'
    must(sha(hist)==HMP,'wrong strict historical MP0');pages=n.support('h26').parse_mp0(hist.read_bytes(),2976).parcels
    ct=collections.Counter();pcount=collections.Counter()
    with contextlib.closing(readonly(geo)) as s,(edition/'S5.body').open('rb') as f:
        attach(s,edition/'slots.sqlite','e')
        for w,o,a,b,forward,_,_,copies in rows:
            ct['historical_logical']+=1;pcount['historical_placements']+=len(copies)
            src=s.execute('select key,a,b,ax,ay,bx,by from segments where way_id=? and ordinal=?',(w,o)).fetchone()
            if src is None:ct['absent_way_ordinal']+=1;continue
            if (src[1],src[2])!=(a,b):ct['source_endpoint_identity_changed']+=1;continue
            q=s.execute('select p.s5off+8*e.slot,e.a,e.b,e.panel from e.s5 e join e.panels p using(panel) where e.key=?',(src[0],)).fetchone()
            if q is None:must(s.execute('select 1 from e.holds where key=?',(src[0],)).fetchone(),'lost occurrence');ct['held_current_field']+=1;continue
            off,sa,sb,panel=q;must((a,b)==(sa,sb),'typed source mismatch')
            u,v,m=struct.unpack('<HHI',os.pread(f.fileno(),8,off))
            coords=[s.execute('select x,y from e.s0 where panel=? and slot=?',(panel,j)).fetchone() for j in (u,v)]
            expected=(tuple(map(n.e5,src[3:5])),tuple(map(n.e5,src[5:7])))
            must(tuple(coords)==expected,'fresh field not bound to E7')
            matched=True;name=False
            for pg,no,*ab in copies:
                page=pages[pg];e=page.edges[no]
                must(e.ends==tuple((x,y) for x,y in ab) and forward==(a<b),'historical crosswalk inconsistent')
                pts=tuple((page.foreign if x else page.positions)[j] for x,j in e.ends)
                if not forward:pts=pts[::-1]
                if pts!=tuple(coords):pcount['different_historical_coordinates']+=1;matched=False
                else:
                    must(e.length==m,'historical model disagrees for the same typed E5 endpoints')
                    pcount['both_typed_ends_and_metric_equal']+=1;name|=no in page.names
            if matched:ct['all_historical_copies_concordant']+=1;ct['named_concordant' if name else 'unnamed_concordant']+=1
            else:ct['historical_shape_not_transferred']+=1
    return {'source_geometry_sha256':sha(geo),'new_build_sha256':sha(edition/'BUILD.json'),'historical_crosswalk_sha256':CROSS,'historical_strict_mp0_sha256':HMP,'counts':dict(ct),'physical_counts':dict(pcount),'native_permissions':0,'note':'Current check compared actual detached S5 prefix and decoded E5 endpoints with every historical placement for each same source way/ordinal/typed occurrence. Author-to-author field concordance only; no stock route masks, complete roadway semantics or native seam tokens.'}
if __name__=='__main__':
    import sys
    print(dump(run(*sys.argv[1:])).decode(),end='')
