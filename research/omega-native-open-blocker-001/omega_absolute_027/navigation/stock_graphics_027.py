"""Stratified, bounded no-hook historical graphics leaf control on actual archived road strokes.
No firmware changes, device I/O, system state or synthetic service results."""
import argparse,hashlib,importlib.util,json,sys,zipfile
from pathlib import Path
from types import SimpleNamespace
def run(base,cells,idx):
    base=Path(base);b=base/'research/omega-native-open-blocker-001';prev=b/'omega_absolute_026/navigation';hist=b/'map_factory_003';sys.path[:0]=list(map(str,(prev,hist)))
    from read_strokes import cells as items
    from road_strokes import sha,require
    from view_027 import View
    require(sha(hist/'native_atlas_mf3.py')=='ae95622aee552b2c8070793fbb492b90b5c733f61a28e4873a6c729ca5d9e66d' and sha(hist/'atlas_mf3.py')=='050e74ef1280957ab3377ca57044febd09f26e05b7b45f1e33c260e030e039ae','unqualified historical recipe')
    from native_atlas_mf3 import stock_coords,NAV,TEXT_SHA
    vm=b/'one_road/s4_field_291.py';require(sha(vm)=='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8','unqualified instruction interpreter')
    spec=importlib.util.spec_from_file_location('shvm',vm);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    with zipfile.ZipFile(base/'NavigationRem.dll.zip') as f:
        name='NavigationRem.dll/section_0.bin';require(len([i for i in f.infolist() if i.filename==name])==1 and f.getinfo(name).file_size==929724,'unqualified original member');text=f.read(name)
    require(hashlib.sha256(text).hexdigest()==TEXT_SHA,'unqualified instruction text')
    vm=mod.VM(text);vm.base=NAV;cells=Path(cells);m=json.loads((cells/'manifest.json').read_bytes());w=m['width'];ox,oy=m['origin_e5'];file=cells/'TYPE20.NON_DRIVABLE.labparts';seen={};cases={}
    for c,i,s,raw in items(file,m,with_raw=True):
        x,y,u,v=s;foreign=(u-ox)//512+w*((v-oy)//512)!=c
        mode='horizontal' if y==v else 'vertical' if x==u else 'diagonal'
        k=mode,foreign,(u>x)-(u<x),(v>y)-(v<y)
        if k not in seen:seen[k]=(c,i,s,raw)
    with open(idx,'rb') as f,file.open('rb') as body:
        view=View(f,body);require(view.pin==sha(file),'wrong physical member')
        for (mode,foreign,dx,dy),(owner,i,s,raw) in sorted(seen.items()):
            result=stock_coords(vm,SimpleNamespace(raw=raw,shape=(s[:2],s[2:])))
            require(result['points']==2 and result['local_stock_decode'],'leaf did not decode two points')
            for x,y in (s[:2],s[2:]):
                hits,stats=view.query((x,y,x,y));require((owner,i,s) in hits,'viewport excludes a leaf-decoded endpoint')
            cases[f'{mode}/cross={foreign}/sign={dx},{dy}']=dict(cell=owner,ordinal=i,output_sha256=result['xy_le_sha256'],instructions=result['steps'])
    return dict(schema='o27/stock-coordinate-classes/v1',cases=cases,isolated_calls=len(cases),checked_endpoints=2*len(cases),input_sha256=sha(file),text_sha256=TEXT_SHA,scope='Original historically pinned coordinate decoder applied to physically reread records. Not scale, rotation, native draw, process or Atlas.',new_native_context=False,native_atlas=False)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('base');p.add_argument('cells');p.add_argument('index');a=p.parse_args();print(json.dumps(run(a.base,a.cells,a.index),sort_keys=True,indent=2))
