"""Source-to-physical-record metric check for anchored local additions."""
import contextlib,ctypes as c,hashlib,io,json,runpy,sys
from collections import Counter
from decimal import Decimal
from pathlib import Path
from xml.etree.ElementTree import iterparse
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from tools.PARCEL_PROVENANCE_VALIDATOR import table,row_at,inflate

def sha(data):return hashlib.sha256(data).hexdigest()

def compare(old,new,expected):
    seen=Counter()
    stable=0
    for p,(a,b) in enumerate(zip(old,new,strict=True)):
        for x,y in zip(a['edges'],b['edges']):
            assert (x['flags'],x['opaque'],x['length_word'])==(y['flags'],y['opaque'],y['length_word'])
            stable+=1
        for e in b['edges'][len(a['edges']):]:
            assert e['flags']==0 and e['opaque']==bytes.fromhex('0000ffff')
            assert all(not foreign for foreign,_ in e['ends'])
            coords=tuple(b['coordinates'][i] for _,i in e['ends'])
            seen[p,coords,e['length_word']]+=1
    assert seen==expected
    return stable

def main():
    if not __debug__: raise RuntimeError('checks mandatory')
    source,candidate,planner,*args=sys.argv[1:]
    src=Path(source).read_bytes(); data=Path(candidate).read_bytes(); base=Path(args[-1]).read_bytes()
    assert sha(src)=='b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52'
    assert sha(data)=='947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2'
    assert sha(base)=='06662bc79627bccfbe8d4d844ea69f7d461d014b2dbff00d443fa1b415c97cc1'
    sys.argv=[planner,*args]
    with contextlib.redirect_stdout(io.StringIO()): plan=runpy.run_path(planner)
    xy,add,owner=map(plan.get,('xy','add','owner'))
    points={}; refs={}; ways={w for w,i in add}
    for _,v in iterparse(io.BytesIO(src)):
        if v.tag not in ('node','way','relation'):continue
        n=int(v.get('id'))
        if v.tag=='node' and n in xy:
            points[n]=tuple(Decimal(v.get(q)) for q in ('lon','lat'))
            assert tuple(round(k*100000) for k in points[n])==xy[n]
        elif v.tag=='way' and n in ways:
            refs[n]=[int(x.get('ref')) for x in v.findall('nd')]
        v.clear()
    proj=c.CDLL('libproj.so.25'); d=c.c_double; pd=c.POINTER(d)
    proj.geod_init.argtypes=[pd,d,d];proj.geod_init.restype=None
    proj.geod_inverse.argtypes=[pd,d,d,d,d,pd,pd,pd];proj.geod_inverse.restype=None
    state=(d*128)();proj.geod_init(state,6378137.,1/298.257223563)
    expected=Counter();mm=[];words=[]
    for (w,i),(u,v) in add.items():
        assert refs[w][i:i+2]==[u,v] and owner[u]==owner[v]
        lon,lat=map(float,points[u]); lon2,lat2=map(float,points[v])
        s=d();proj.geod_inverse(state,lat,lon,lat2,lon2,c.byref(s),None,None)
        m=round(s.value*1000); word=(m*3937+600000)//1200000
        assert word>0
        mm.append(m);words.append(word);expected[owner[u],(xy[u],xy[v]),word]+=1
    def decode(buf):
        _,cat,rect=table(buf)
        out=[]
        for p in range(len(rect)):
            meta,z=row_at(buf,cat,p);out.append(read(inflate(z,meta['raw_size'])))
        return out
    old,new=decode(Path(args[-1])),decode(Path(candidate))
    n=compare(old,new,expected)
    p=next(p for p,(a,b) in enumerate(zip(old,new)) if len(a['edges'])<len(b['edges']))
    neg=[]
    for i,field,value in [(0,'flags',old[p]['edges'][0]['flags']^1),(0,'opaque',b'ABCD'),
                          (len(old[p]['edges']),'length_word',0),(len(old[p]['edges']),'length_word',1+new[p]['edges'][len(old[p]['edges'])]['length_word'])]:
        e=new[p]['edges'][i]; prev=e[field];e[field]=value
        try: compare(old,new,expected)
        except AssertionError: neg.append(field)
        else:raise AssertionError('accepted mutation')
        finally:e[field]=prev
    print(json.dumps(dict(candidate=sha(data), baseline=sha(base), source=sha(src), added=len(mm),
        retained_physical_records=n,wgs84_mm_span=[min(mm),max(mm)],word_span=[min(words),max(words)],
        negatives_rejected=neg,release='NO_GO',scope='Coordinate-incidence multiset with independent Karney WGS84 metric; flags preserved, not validated as native semantics'),indent=2))

if __name__=='__main__':main()
