from pathlib import Path
from tempfile import TemporaryDirectory
import json,sys
from cty_city_lab import run,encode,audit_bytes
mp,r,polygon=map(Path,sys.argv[1:])
pin='782a76306b69be6e7553af6a4fe1e317e318b391be2fef2776eb5b35e34cd707'
def bad(fn,*a):
    try:fn(*a)
    except (ValueError,FileExistsError):return
    raise AssertionError('bad input accepted')
with TemporaryDirectory() as t:
    p=Path(t)
    a,b=(p/f'{k}.NON_DRIVABLE.ctylab' for k in 'ab')
    receipt=run(mp,r,pin,polygon,a,'build')
    assert run(mp,r,pin,polygon,b,'build')==run(mp,r,pin,polygon,a,'verify')==receipt
    assert a.read_bytes()==b.read_bytes()
    bad(run,mp,r,pin,polygon,a,'build')
    bad(run,mp,r,'0'*64,polygon,b,'verify')
    bad(run,mp,r,pin,polygon,p/'CTY','build')
    c=p/'changed.mp0';c.write_bytes(mp.read_bytes()+b'!')
    bad(run,c,r,pin,polygon,b,'verify')
    expected=receipt['city_lab_envelope']
    bad(audit_bytes,encode((expected[0]-1,*expected[1:])),expected)
    print(json.dumps(receipt,sort_keys=True,indent=2))
