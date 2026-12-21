"""Independent isolated O15 absolute-coordinate leaf on O28 provider-read authored type195 rows."""
import argparse,collections,hashlib,importlib.util,json,struct,sys,zipfile
from pathlib import Path
from viewer_028 import baseline,Provider,need
def sha(b):return hashlib.sha256(b).hexdigest()
def run(base,cohort,pin):
    root=Path(base)/'research/omega-native-open-blocker-001'
    sys.path[:0]=[str(root/'omega_absolute_015/atlas'),str(root/'omega_absolute_005'),str(root/'map_factory_003')]
    from atlas_l15 import decoded_geometry,DEP
    import atlas_fea_paths_mf5 as mf
    import native_atlas_mf3 as nat
    import pypcode
    need(pypcode.__version__=='3.3.3','wrong arithmetic interpreter')
    for path in ('omega_absolute_005/atlas_fea_paths_mf5.py','map_factory_003/native_atlas_mf3.py','one_road/s4_field_291.py'):
        need(sha((root/path).read_bytes())==DEP[path],'historical dependency drift')
    spec=importlib.util.spec_from_file_location('stock_vm',root/'one_road/s4_field_291.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    with zipfile.ZipFile(Path(base)/'NavigationRem.dll.zip') as z:
        name='NavigationRem.dll/section_0.bin';need(z.namelist().count(name)==1 and z.getinfo(name).file_size==929724,'text extent')
        text=z.read(name)
    need(sha(text)==nat.TEXT_SHA,'original instruction text differs');vm=m.VM(text);vm.base=nat.NAV
    with baseline(base).Bundle(base,cohort,pin) as b:
        pr=Provider(b);idx=json.loads(pr.open_member('FEA.INDEX').read());fea=pr.open_fea('FEA',expected_sha256=idx['fea_sha256']);chosen={};long=short=0
        for ci,row in enumerate(fea.layers[1]):
            if not row[3]:continue
            buf=fea.cell(1,ci);a=0
            for ord in range(row[3]):
                k,fl,sub,n,x,y,mask=struct.unpack_from('>BBHiiiB',buf,a);name_end=buf.index(b'\0',a+17,a+52);label=buf[a+17:name_end];g=name_end+1;w=buf[g:g+16];a=g+16
                need((k,fl,n)==(195,7,2) and len(w)==16,'wrong label class')
                long+=int(len(label)>6);short+=int(len(label)<=6)
                # First per label length × city-independent physical-cell parity; no new manufactured cases.
                chosen.setdefault((len(label),ci%2),(ci,ord,struct.pack('<BBHiiiB',k,fl,sub,n,x,y,mask)+bytes(63),w))
            need(a==len(buf),'cell claim drift')
        stores=steps=0;out=hashlib.sha256()
        for key,(ci,ord,h,w) in sorted(chosen.items()):
            got,r=decoded_geometry(vm,mf,h,w)
            need(got==struct.pack('<4i',*struct.unpack('>4i',w)) and r['word_stores']==4,'stock output mismatch')
            stores+=4;steps+=r['steps'];out.update(struct.pack('<II',ci,ord)+got)
        return dict(proof='ACTUAL_TYPE195_ABSOLUTE_COORDINATE_LEAF',caller_input='Decoded ordinary record header + physically reread original 16-byte authored payload; no fabricated process or graphics object.',cases=len(chosen),actual_ordered_word_stores=stores,interpreter_steps=steps,stock_section_sha256=nat.TEXT_SHA,fea_sha256=idx['fea_sha256'],checked_outputs_sha256=out.hexdigest(),labels_at_most_six_ascii_bytes=short,labels_more_than_six_ascii_bytes=long,
         scope='Numeric decoding, not text layout acceptance. In the earlier isolated plain-shield path text longer than six bytes could be rejected. Diagnostic labels do NOT prove Siemens street text rendering.',real_frame=False,live_atlas=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('base');p.add_argument('cohort');p.add_argument('pin');q=p.parse_args();print(json.dumps(run(q.base,q.cohort,q.pin),indent=2,sort_keys=True))
