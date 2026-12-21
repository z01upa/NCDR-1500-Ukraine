"""Run only the previously pinned non-system coordinate conversion on actual O26 cell records.
No header, optical device, kernel, process, registration, system hooks or fake returns.
"""
from pathlib import Path
from types import SimpleNamespace
import argparse,hashlib,importlib.util,json,sys,zipfile
from road_strokes import require,sha
from read_strokes import cells,verify
def run(base,db,out,way):
    base,out=Path(base).resolve(),Path(out);receipt=verify(db,out,way)
    require(way is not None and 0<receipt['records']<=4096,'single-way bounded control')
    root=base/'research/omega-native-open-blocker-001';hist=root/'map_factory_003'
    require(sha(hist/'native_atlas_mf3.py')=='ae95622aee552b2c8070793fbb492b90b5c733f61a28e4873a6c729ca5d9e66d' and sha(hist/'atlas_mf3.py')=='050e74ef1280957ab3377ca57044febd09f26e05b7b45f1e33c260e030e039ae','wrong historical coordinate converter recipe')
    path=root/'one_road/s4_field_291.py';vm_pin=sha(path)
    require(vm_pin=='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8','wrong SH4 interpreter recipe')
    sys.path.insert(0,str(hist))
    from native_atlas_mf3 import stock_coords, NAV,TEXT_SHA
    spec=importlib.util.spec_from_file_location('o26_coord_vm',path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    with zipfile.ZipFile(base/'NavigationRem.dll.zip') as z:
        part='NavigationRem.dll/section_0.bin'
        require(sum(i.filename==part for i in z.infolist())==1 and z.getinfo(part).file_size==929724,'wrong module member');text=z.read(part)
    require(hashlib.sha256(text).hexdigest()==TEXT_SHA,'wrong stock instruction text')
    vm=module.VM(text);vm.base=NAV;meta=json.loads((out/'manifest.json').read_text());seen=0;steps=[];digest=hashlib.sha256()
    for c,i,s,raw in cells(out/'TYPE20.NON_DRIVABLE.labparts',meta,with_raw=True):
        # Caller-owned coordinate bytes and count=2 from the verified type20
        # record are inputs, not substitute replies of any system function.
        result=stock_coords(vm,SimpleNamespace(raw=raw,shape=(s[:2],s[2:])))
        require(result['points']==2 and result['local_stock_decode'],'stock decode did not return')
        digest.update(bytes.fromhex(result['xy_le_sha256']));steps.append(result['steps']);seen+=1
    return dict(profile=receipt['profile'],way_id=way,physical_cell_sha256=receipt['wire_sha256'],records=seen,
        points=2*seen,per_call_steps=sorted(set(steps)),total_instructions=sum(steps),ordered_coordinate_output_digest=digest.hexdigest(),
        stock_instruction_text_sha256=TEXT_SHA,pinned_vm_sha256=vm_pin,entry='0x01013718',interpreter='pypcode SH4 little-endian',
        scope='isolated OEM coordinate conversion only; input physically read from detached FEA cells; not FEA open, route, native drawing, or Atlas surface',
        native_file_session=False,stock_full_atlas=False,stock_full_route=False,no_hooks=True,no_oem_code_changes=True)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('base');p.add_argument('source');p.add_argument('component');p.add_argument('--way',type=int,required=True)
    a=p.parse_args();print(json.dumps(run(a.base,a.source,a.component,a.way),sort_keys=True))
