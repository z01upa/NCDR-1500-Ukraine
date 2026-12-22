"""Independent O30 Python angular oracle plus observed sparse field readback on pinned originals."""
import argparse,importlib.util,sys,hashlib,json,struct,tempfile,subprocess,os
from pathlib import Path
import mmap
def mapped(p):
 with p.open('rb') as f:return mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
from collections import Counter,defaultdict
def module(name,p):
 s=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def run(base,work,studypath,exe,out):
 mf=base/'research/omega-native-open-blocker-001/map_factory_001'
 o=module('S4O30',studypath);h=module('MFreader',mf/'heldout_uk.py');c=module('Mask031',Path(__file__).with_name('dated_s4_compiler_031.py'))
 results={}
 for report in sorted(work.glob('*.study.json')):
  label=report.name.split('.')[0];p=work/(label+'.MP0');pin=sha(p)
  wanted='73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e' if label=='EUZ' else json.loads((mf/f'original_cd_{label[-4:]}.json').read_bytes())['mp0_sha256']
  if pin!=wanted:raise ValueError('wrong source member')
  class Image:
   decode=h.Image.decode
  im=Image();im.mp=mapped(p);n=struct.unpack_from('<H',im.mp,112)[0];im.rows=list(h.CAT.iter_unpack(im.mp[114:114+h.CAT.size*n]))
  stride=max(1,(n+4)//5);deg=defaultdict(Counter);masks_read=0;held=0
  for pi in range(0,n,stride):
   b=im.decode(pi);tb=list(h.PAIR.iter_unpack(b[:44]));begin,count=tb[4]
   j=0
   while j<count:
    d=b[begin+10*j]&15
    if not 1<=d<=7:break
    j+=1+(d>4)
   if j!=count:held+=1;continue
   try:
    edges={i:(f,line,u,v) for i,f,_,_,line,u,v in h.parcel(im,pi,True)}
   except ValueError:
    held+=1;continue
   incident=defaultdict(list)
   for eid,(flags,_,u,v) in edges.items():
    if not flags&4096:incident[u].append((eid,0))
    if not flags&8192:incident[v].append((eid,1))
   j=0
   while j<count:
    z=begin+10*j;d=b[z]&15;wide=d>4;ar=struct.unpack_from('<'+'H'*d,b,z+(4 if wide else 2));sb=b[z+1] if wide else b[z]>>4
    hypothetical=[]
    for k,slot in enumerate(ar):
     ss=(sb>>k)&1; f,line,u,v=edges[slot];hypothetical.append((slot,ss,o.ray(line,ss)))
    hits=o.hypotheses(hypothetical);r=deg[d];r['heads']+=1
    for k in ('cyclic_cw','cyclic_ccw','slot_ascending_legacy','bearing_east_ccw'):
     if hits[k] is not None:r[k+'_eligible']+=1;r[k+'_matches']+=int(hits[k])
    if d==1:
     (slot,side),=incident[j] # independent S5 endpoint enumeration, not S4 readback
     fields=c.compile_observed_one_arm(b[z:z+10],incident[j]);assert len(fields)==3
     masks_read+=1
    j+=1+wide
  with tempfile.TemporaryDirectory(dir=work) as t:
   cr=json.loads(subprocess.check_output([str(exe.resolve()),str(p.resolve()),str(Path(t)/'shapes.tiles'),'train'],env={**os.environ,'S4_VALIDATION_STRIDE':str(stride)}))
  for i,r in cr['cohorts'][0].items():
   s=deg[int(i)];assert s['heads']==r['heads']
   for x,y in [('cyclic_cw','cyclic_tangent_cw'),('cyclic_ccw','cyclic_tangent_ccw'),('slot_ascending_legacy','ascending_slot'),('bearing_east_ccw','east_tangent_ccw')]:
    assert [s[x+'_eligible'],s[x+'_matches']]==r['tests'][y]
  results[label]=dict(member_sha256=pin,stride=stride,parcels_sampled=len(range(0,n,stride)),parcels_withheld=held,heads=sum(v['heads'] for v in deg.values()),degree_one_sparse_projections_matching_original=masks_read,by_degree=deg,match=True)
 return dict(method='five deterministic parcel positions per available member; MF001 original Python geometry reader + separately supplied ChatGPT O30 S4 oracle, compared to independent C++ counter; this is not another full original census',oracle_sha256=sha(studypath),reader_sha256=sha(mf/'heldout_uk.py'),editions=results)
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for k in ('base','work','oracle','exe','out'):p.add_argument(k,type=Path)
 a=p.parse_args();a.out.write_text(json.dumps(run(a.base,a.work,a.oracle,a.exe,a.out),indent=2,sort_keys=True)+'\n')
