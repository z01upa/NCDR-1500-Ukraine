"""Self-consistent transport digests must not obscure wrong typed field content."""
import contextlib,json,os,shutil,sqlite3,sys,tempfile
from pathlib import Path
from scale_fields_027 import FILES,dump,inventory,verify,must
def probe(base,g,da,db):
 a,b=map(Path,(da,db));allres={}
 def test(name,target,fn):
    with tempfile.TemporaryDirectory(dir=a.parent) as tmp:
        p=Path(tmp)/'negative.NON_DRIVABLE';p.mkdir()
        for k in (*FILES,'BUILD.json'):
            if k==target or k=='BUILD.json':shutil.copyfile(a/k,p/k)
            else:os.link(a/k,p/k)
        m=json.loads((p/'BUILD.json').read_bytes());fn(p,m)
        m['artifacts']=inventory(p);(p/'BUILD.json').write_bytes(dump(m))
        try:verify(base,g,p)
        except (ValueError,sqlite3.Error) as ex:allres[name]={'result':'REJECTED','reason':str(ex)}
        else:raise AssertionError('unexpected acceptance '+name)
 def switched(p,m):
    f=p/'S5.body'
    with f.open('r+b') as s:bits=s.read(4);s.seek(0);s.write(bits[2:4]+bits[:2])
 def zeroed(p,m):
    with (p/'S4.body').open('r+b') as s:s.seek(2);s.write(b'\0')
 def slot(p,m):
    with contextlib.closing(sqlite3.connect(p/'slots.sqlite')) as con:
        k=con.execute('select key from s5 limit 1').fetchone()[0];con.execute('update s5 set a=b where key=?',(k,));con.commit()
 test('direction_swapped_keep_length','S5.body',switched)
 test('unknown_S4_head','S4.body',zeroed)
 test('same_key_wrong_typed_id','slots.sqlite',slot)
 test('foreign_layout_S5_rehashed','S5.body',lambda p,m: shutil.copyfile(b/'S5.body',p/'S5.body'))
 test('invented_native_permission','BUILD.json',lambda p,m:m.update(native_permissions=1))
 return allres
if __name__=='__main__':print(dump(probe(*sys.argv[1:])).decode(),end='')
