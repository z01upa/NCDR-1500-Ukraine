"""Revision-binding and synthetic build controls; no real POI provenance asserted."""
from pathlib import Path
import json,sys,tempfile
from pdx_city_lab import bind,build

def no(f,*a):
    try:f(*a)
    except (ValueError,FileExistsError):return
    raise AssertionError("negative accepted")

mp,r,example=map(Path,sys.argv[1:])
rev="782a76306b69be6e7553af6a4fe1e317e318b391be2fef2776eb5b35e34cd707"
_,box=bind(mp,r,rev)
with tempfile.TemporaryDirectory() as t:
    p=Path(t)
    profile=p/'profile.json'
    a,b=(p/f'{c}.NON_DRIVABLE.pdxlab' for c in 'ab')
    d=json.loads(example.read_bytes())
    d['dataset']='KHK.LAB.PDX'
    d['bounds']=list(box)
    for j,c in enumerate(d['categories']):
        for i,pt in enumerate(c['points']):
            pt.update(x=box[0]+15*i,y=box[1]+j*121)
    profile.write_text(json.dumps(d))
    receipt=build(mp,r,rev,profile,a)
    assert build(mp,r,rev,profile,b)==receipt and a.read_bytes()==b.read_bytes()
    no(build,mp,r,'0'*64,profile,b)
    no(build,mp,r,rev,profile,b)
    no(build,mp,r,rev,profile,p/'release.PDX')
    corrupt=p/'map.mp0';corrupt.write_bytes(mp.read_bytes()[:-1]+b'\xff')
    no(build,corrupt,r,rev,profile,b)
    out=p/'neg.NON_DRIVABLE.pdxlab'
    d['categories'][0]['points'][0]['x']=box[2]+1
    profile.write_text(json.dumps(d))
    no(build,mp,r,rev,profile,out)
    assert not out.exists()
    print(json.dumps(receipt,sort_keys=True,indent=2))
