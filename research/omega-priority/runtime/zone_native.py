"""Run separately with owner-authorized NavigationRem; output no binary material."""
import sys,hashlib,json
from pathlib import Path
import zone_lab
if not __debug__:raise RuntimeError('assertions required')
nav,harness,mp,zone=map(Path,sys.argv[1:])
def h(p):return hashlib.sha256(p.read_bytes()).hexdigest()
assert h(harness)=='4c4c594be240eda887a9469acfce6ce48c3f947ec562e29012700a1f3feb0212'
assert h(nav.with_name('section_1.bin'))=='87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751'
assert h(nav.with_name('section_2.bin'))=='f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3'
exec(harness.read_text().split('out=[]')[0])
proof=zone_lab.verify(mp,zone)
b=zone.read_bytes()
assert zone_lab.digest(b)==proof['zone_sha256']
cases={}
for case,blob in [('zone',b),('other_key',zone_lab.encode('abc')),('bad_level',b[:-1]+b'8'),('incomplete_tail',b+b' 20261215'),('control_tail',b+b' 20261215 '+b'1'*50)]:
    vm=Loaded(rom)
    status,steps=run(0x1054f40,FILE,begin)
    rows=num(0x1137668)
    valid=case not in ('bad_level','incomplete_tail')
    assert status==('0x0' if valid else '0xffffffff') and rows==int(valid)
    row={'status':status,'rows':rows}
    if valid:
        row.update(key=z(vm,0x11375a4).decode(),mask=num(0x11375c8,2),numeric_field=num(0x11375cc))
        assert row['key']==('abc' if case=='other_key' else proof['key'])
        assert row['mask']==proof['mask'] and row['numeric_field']==(20261215 if case=='control_tail' else 12345678)
    cases[case]=row
proof.update(tokenizer_controls=cases, parser_only=True, mount_proven=False)
print(json.dumps(proof,indent=2,sort_keys=True))
