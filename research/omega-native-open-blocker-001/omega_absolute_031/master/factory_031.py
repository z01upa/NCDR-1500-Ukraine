"""Independent integration on actual O25/O27/O28/O29 materializations; no native media or permission writer."""
import argparse, hashlib, json, os, sqlite3, subprocess, sys, time
from pathlib import Path
ST='research/omega-native-open-blocker-001'
NAMES=('pisochyn','kharkiv','dnipro','kryvyi-rih','multiregion-windows')
def sh(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def me(path):return json.loads(Path(path).read_bytes())
def run(args):
    r=subprocess.run([sys.executable,'-B',*map(str,args)],capture_output=True,text=True)
    if r.returncode:raise ValueError((r.stderr or r.stdout)[-1200:])
    return json.loads(r.stdout)
def write(p,d):p.write_text(json.dumps(d,indent=2,sort_keys=True)+'\n')
def prep(repo,geo,work,name,layout):
    d=repo/ST; r=me(d/'omega_absolute_029/mp0/DATED-MP0-BUILDS-029.json')[name][layout][0]
    if sh(geo)!=r['geometry']:raise ValueError('different source geometry')
    out=work/(name+'-'+layout+'.NON_DRIVABLE.sqlite')
    observed=None
    if not out.exists():observed=run([d/'omega_absolute_029/mp0/dated_mp0_029.py','build',repo,geo,layout,out])
    if sh(out)!=r['file_sha256']:raise ValueError('different typed pages')
    if observed is not None:
        write(work/(name+'-'+layout+'.typed.json'),{'profile':name,'layout':layout,'actual_private_file_sha256':sh(out),'source_sha256':sh(geo),'observed_builder_readback':observed,'complete_mp0':False,'native':False})
    return out
def fea(repo,geo,work,name):
    d=repo/ST; b=work/('frame-'+name); a=b/'REGION.NON_DRIVABLE.fealab'
    observed=None
    if not b.exists():observed=run([d/'omega_absolute_028/navigation/region_feas_028.py',repo,geo,b])
    old=me(d/'omega_absolute_028/navigation'/('REGIONAL-FEA-'+('union' if name==NAMES[-1] else name)+'.json'))
    if sh(a)!=old['fea_sha256']:raise ValueError('different base graphic')
    if observed is not None:
        write(work/(name+'.frame.json'),{'profile':name,'actual_private_file_sha256':sh(a),'source_sha256':sh(geo),'actual_frame_readback':observed,'native':False})
    return a
def process(repo,geo,work,searchroot,lib,receipt,name,layout):
    d=repo/ST; g=sh(geo); s=searchroot/(name+'-'+layout+'.NON_DRIVABLE'); f=searchroot/'fields'/(name+'-'+layout+'.NON_DRIVABLE')
    p=prep(repo,geo,work,name,layout)
    cert={'profile':name,'layout':layout,'geometry_sha256':g,'partial_sha256':sh(p),'source_readback':'producer verifies source IDs, S0/S2/S5 and metrics','scope':'LAB / NON_DRIVABLE','native':False,'fresh_complete_mp0':False}
    result=run([lib/'OMEGA_030_O29_SQLite_adapter/adapter.py',geo,p,'--source-sha256',g,'--partial-sha256',cert['partial_sha256']])
    cert['independent_typed_control']=result
    write(work/(name+'-'+layout+'.independent-typed.json'),result)
    a=fea(repo,geo,work,name)
    cert['independent_FEA']=run([lib/'OMEGA_030_O29_search_graphics_adapter/search_graphics.py','fea',a,sh(a),'--source',geo,'--source-pin',g])
    write(work/(name+'.independent-frame.json'),cert['independent_FEA'])
    source_pin=sh(s/'EDITION.json');field_pin=sh(f/'BUILD.json')
    pinned=me(d/'omega_absolute_029/resource/REGIONAL-SEARCH-DOMAINS-029.json')['evidence'][name]['checks']['physical_editions']
    if source_pin!=next(x['manifest_sha256'] for x in pinned if x['layout']==layout):raise ValueError('search edition differs from baseline')
    cert['independent_civic']=run([lib/'OMEGA_030_O29_search_graphics_adapter/search_graphics.py','search',s,source_pin,f,field_pin,'--source',geo,'--source-pin',g])
    # Fresh rebinding explicitly reads typed node, source edge, physical parcel+slot, edition and graphic geometry.
    m=d/'omega_absolute_029/master';sys.path.insert(0,str(m))
    from relocate_s7_029 import execute
    rb=work/(name+'-'+layout+'-s7.NON_DRIVABLE')
    if rb.exists():raise ValueError('refuse to reuse relocated output')
    ss=execute(repo,geo,f,s,p,rb);cert['new_execution_of_existing_physical_relocation']={k:v for k,v in ss.items() if not isinstance(v,(list,dict))}
    from civic_fea_031 import audit as independent_join
    cert['independent_wire_civic_FEA']=independent_join(geo,p,s,rb,a)
    cert['unproven']=['full S4/S5 generative contract','route permissions','native OEM','graphical street-label anchor not included in this baseline fine FEA check']
    write(receipt,cert)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('command',choices=['prepare','verify','frame']);p.add_argument('repo',type=Path);p.add_argument('geometry',type=Path);p.add_argument('work',type=Path);p.add_argument('name',choices=NAMES);p.add_argument('layout',choices=['a','b']);p.add_argument('--searchroot',type=Path);p.add_argument('--library',type=Path);p.add_argument('--receipt',type=Path)
    a=p.parse_args();repo=a.repo.resolve();g=a.geometry.resolve();w=a.work.resolve()
    if a.command=='prepare':print(prep(repo,g,w,a.name,a.layout))
    elif a.command=='frame':print(fea(repo,g,w,a.name))
    else:process(repo,g,w,a.searchroot.resolve(),a.library.resolve(),a.receipt.resolve(),a.name,a.layout)
