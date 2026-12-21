"""Independent source-to-neutral comparator. No imports from the geometry writer."""
import argparse,hashlib,json,math,sqlite3
from contextlib import closing
from fractions import Fraction
from itertools import groupby
from pathlib import Path
def accepted(a,b,box):
    """Liang-Barsky clip interval, exact integer/rational, incl. boundary contacts."""
    x,y=a;z,t=b;l,d,r,u=box
    if l<=x<=r and d<=y<=u or l<=z<=r and d<=t<=u:return True
    if max(x,z)<l or min(x,z)>r or max(y,t)<d or min(y,t)>u:return False
    lo=0;hi=1
    for p,q in [(x-z,x-l),(z-x,r-x),(y-t,y-d),(t-y,u-y)]:
        if p==0:
            if q<0:return False
        elif p<0:lo=max(lo,Fraction(q,p))
        else:hi=min(hi,Fraction(q,p))
    return lo<=hi
def verify(index,geom):
    uri=lambda p:Path(p).resolve().as_uri()+'?mode=ro'
    with closing(sqlite3.connect(uri(index),uri=True)) as c:
        c.execute('ATTACH DATABASE ? AS g',(uri(geom),))
        receipt=json.loads(c.execute("SELECT value FROM manifest WHERE key='receipt'").fetchone()[0])
        m=dict(c.execute('SELECT k,v FROM g.meta'));boxes=json.loads(m['bbox_e7'])
        if receipt['source_sha256']!=m['source_sha256'] or receipt['index_sha256']!=m['source_index_sha256']:raise ValueError('source edition mismatch')
        # Re-select complete original ways; here clipping is a second, unrelated implementation.
        sql="""SELECT w.id,r.ordinal,r.target_kind,n.lon_e7,n.lat_e7,g.id IS NOT NULL FROM objects w
          LEFT JOIN refs r ON r.owner_kind='way' AND r.owner_id=w.id LEFT JOIN objects n ON n.kind=r.target_kind AND n.id=r.target_id
          LEFT JOIN g.ways g ON g.id=w.id WHERE w.kind='way' AND json_type(w.tags,'$.highway')='text' ORDER BY w.id,r.ordinal"""
        nways=0;expected_n=0
        for wid,group in groupby(c.execute(sql),key=lambda row:row[0]):
            rows=list(group);pts=[r[3:5] for r in rows]
            valid=len(rows)>=2 and all(r[1]==i and r[2]=='node' and None not in pts[i] for i,r in enumerate(rows))
            keep=valid and (boxes is None or any(accepted(a,b,bx) for a,b in zip(pts,pts[1:]) for bx in boxes))
            if keep!=bool(rows[0][5]):raise ValueError('source way selection mismatch')
            if keep:nways+=1;expected_n+=len(rows)-1
        if c.execute('SELECT count(*) FROM g.ways').fetchone()[0]!=nways:raise ValueError('foreign way')
        if c.execute("""SELECT 1 FROM g.ways w JOIN objects o ON o.id=w.id AND o.kind='way' WHERE w.tags!=o.tags OR w.name!=coalesce(json_extract(o.tags,'$.name'),'') LIMIT 1""").fetchone():raise ValueError('source name or tags changed')
        # Reconstruct each ordered source segment from original typed refs, including repeated node pairs.
        sql="""SELECT s.a,s.b,s.ax,s.ay,s.bx,s.by,s.length_mm,r.target_id,t.target_id,a.lon_e7,a.lat_e7,b.lon_e7,b.lat_e7
          FROM g.segments s LEFT JOIN refs r ON r.owner_kind='way' AND r.owner_id=s.way_id AND r.ordinal=s.ordinal
          LEFT JOIN refs t ON t.owner_kind='way' AND t.owner_id=s.way_id AND t.ordinal=s.ordinal+1
          LEFT JOIN objects a ON a.kind='node' AND a.id=r.target_id LEFT JOIN objects b ON b.kind='node' AND b.id=t.target_id"""
        n=0;maxerr=0; k=math.pi/1800000000
        for r in c.execute(sql):
            if r[:6]!=r[7:]:raise ValueError('directed endpoint/reference or source coordinate mismatch')
            _,_,x,y,z,t,mm=r[:7];a=y*k;b=t*k;d=(z-x)*k
            # Vincenty spherical central angle; different formula from writer's haversine.
            c1=math.cos(b)*math.sin(d);c2=math.cos(a)*math.sin(b)-math.sin(a)*math.cos(b)*math.cos(d)
            dot=math.sin(a)*math.sin(b)+math.cos(a)*math.cos(b)*math.cos(d)
            dist=round(6371008800*math.atan2(math.hypot(c1,c2),dot));maxerr=max(maxerr,abs(dist-mm));n+=1
        if n!=expected_n or maxerr>1:raise ValueError('missing total segments or length disagreement')
        return {'profile':m['profile'],'source_sha256':receipt['source_sha256'],'geometry_sha256':m['geometry_sha256'],'matched_ways':nways,'matched_ordered_source_segments':n,'maximum_independent_spherical_difference_mm':maxerr,'metric_is_not_oem_length':True,'permission_granted':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('index');p.add_argument('geom');print(json.dumps(verify(**vars(p.parse_args())),sort_keys=True))
