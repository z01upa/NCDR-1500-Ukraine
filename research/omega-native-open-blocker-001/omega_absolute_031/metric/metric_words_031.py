"""LAB diagnostic: check individual consecutive source-chord fields for geometry in a pinned dated SQLite; no inference of mapping to native edge records."""
import argparse, collections, hashlib, json, sqlite3, struct, tempfile
from pathlib import Path
from metric_control_031 import compile_metric
from short_partition_031 import e5

def stored_reader(b):
    if len(b)!=4:raise ValueError('not a complete metric field')
    return sum(x<<s for x,s in zip(b,(0,8,16,24)))
def run(db,expected,odir):
    from math import hypot,cos,pi,floor
    def control(c,d):
        ph=(c[1]+d[1])//2
        return int(floor(hypot((d[0]-c[0])*6378137*cos(ph*pi/18000000),(d[1]-c[1])*6356752.3)*pi/18000000*(3937/1200)+.5))
    with db.open('rb') as f:got=hashlib.file_digest(f,'sha256').hexdigest()
    if got!=expected:raise ValueError('wrong dated geometry source')
    # Independent prequalified consecutive OSM node pairs in the O25 geometry schema.
    con=sqlite3.connect(db.resolve().as_uri()+'?mode=ro&immutable=1',uri=True);count=collections.Counter();physical=hashlib.sha256(); keys=hashlib.sha256()
    with tempfile.TemporaryFile() as f:
        def rows():return con.execute('select key,ax,ay,bx,by from segments order by key')
        for k,ax,ay,bx,by in rows():
            a=(e5(ax),e5(ay));b=(e5(bx),e5(by)); word=compile_metric((a,b),has_s10=False,has_compiled_e5_endpoints=True,verified_domain=True)
            if not word:count['HELD_COLLAPSED' if a==b else 'HELD_OUTSIDE_VALIDATED_DIRECT_DOMAIN']+=1;continue
            f.write(word);count['chord_metric_fields_emitted']+=1;physical.update(word);keys.update((k+'\n').encode())
        f.seek(0)
        for k,ax,ay,bx,by in rows():
            a=(e5(ax),e5(ay));b=(e5(bx),e5(by));metric=control(a,b)
            if a==b or not (4<=metric<=812459 and abs(a[0]-b[0])<=373771 and abs(a[1]-b[1])<=158907 and all(0<p[1]<=9000000 and abs(p[0])<=18000000 for p in (a,b))):continue
            if stored_reader(f.read(4))!=metric:raise ValueError('binary metric field mismatch')
            count['independent_field_readbacks']+=1
        if f.read(1):raise ValueError('unexpected remaining fields')
    con.close()
    (odir/'METRIC-FIELD-READBACK-031.json').write_text(json.dumps(dict(counts=dict(count),emitted_sha256=physical.hexdigest(),source_sha256=got,ordered_key_sha256=keys.hexdigest(),scope='Non-drivable single fields. Stored word under historical min 4 held conservatively, not proven invalid. No complete S5/MP0. No S10 or new road permissions.'),indent=2,sort_keys=True)+'\n')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('sqlite',type=Path);p.add_argument('pinned_sha256');p.add_argument('out',type=Path);a=p.parse_args();run(a.sqlite,a.pinned_sha256,a.out)
