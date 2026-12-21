"""Fresh host-only integration and semantic negative controls on owner-produced LAB copies; never modifies inputs."""
from contextlib import ExitStack
import argparse, hashlib, json, os, resource, shutil, struct, sys, tempfile, time
from pathlib import Path
from cross_resource_session_029 import CrossResourceSession, D, KINDS, modules, need, term, at
BASE_SHA="29b423d5a8b19c26f1e965c06665a74b7aad80c8"
PINS=("adaaf2267e2f6af9aacca76dd05d834ddd0481a9e77e1192627e46a98b4f91f0","e03277fd9cccbeb22e7bd28c83fed10fd04a1b4b3f42f5ee417ea1a207d86538")
def digest(b):return hashlib.sha256(b).hexdigest()
def enc(x):return (json.dumps(x,sort_keys=True,separators=(',',':'))+'\n').encode()
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def receipt(out,name,d): (out/name).write_text(json.dumps(d,sort_keys=True,indent=2)+'\n')
def report_native(base,out):
    old=json.loads((base/D/'omega_absolute_028/provider/SDK-STATUS-028.json').read_text())
    files={}
    for n,e in old['exact_prepared_sources'].items():
        dep=n.rsplit('_',1)[1][:3]
        p=base/D/('omega_absolute_'+dep)/'provider'/n
        need(sha(p)==e,'source staging mismatch');files[n]={'path':str(p.relative_to(base)),'sha256':e}
    paths={x:bool(shutil.which(x)) for x in ('shcl.exe','clsh.exe','link.exe')}
    r={'scope':'No qualified licensed Siemens CE 2.12 SH4 SDK/CRT/import libraries or OEM session supplied. No new search of generic SKUs; PATH alone is not qualification. No host I/O credited.','observed_on_path':paths,'sources_rechecked_not_target_builds':files,'source_count':len(files),'qualified_target_builds':0,'native_sessions':0,'native_handles':0,'native_bytes':0,'file':'\\Windows\\LK841_17.fnt','offline_reference_only':'b34d0458dcc30cc9a130520969ba66a8de5f06e3d605b61540ebf3263328c77e','required':'two independent ordinary W32A sessions/read 64 + 6599 on one handle, compare 6663 bytes and EOF, close and reopen, compare all bytes, missing-file refusal','result':'BLOCKED_EXTERNAL','release':'BLOCKER 001 / NO_GO'}
    receipt(out,'W32A-STATUS-029.json',r)
    receipt(out,'DATA-MANAGER-STATUS-029.json',{'result':'BLOCKED_EXTERNAL','native_w32a':False,'native_cdfs_benelux_mount':False,'native_data_manager_registration':False,'native_resources_opened':0,'inherited_offline_comparison_not_native':23,'host_provider_eligibility':'LAB only','required':'Qualified Siemens board/services, live W32A, ordinary BeNeLux mount and independent 23-resource comparison, normal registration and handoff.','release':'BLOCKER 001 / NO_GO'})
def benchmark(base,root,pin,qs):
    v,_=modules(base);start=time.perf_counter();reg=v.baseline(base)
    with reg.Bundle(base,root,pin) as b,CrossResourceSession(base,v.Provider(b)) as s:
        opened=time.perf_counter();t=opened
        cities={}
        for n in range(s.count['CTY']):
            i,raw=struct.unpack('<I30x76s68x',at(s.files['CTY'],94+178*n,178));cities[i]=term(raw).decode()
        groups={}
        for i in range(s.count['RD']):
            c,txt=struct.unpack('<I20x36s',at(s.files['RD'],94+60*i,60));groups.setdefault(c,[]).append((i,term(txt).decode()))
        checks=0
        for c,rows in groups.items():
            for i,txt in rows:
                hit=s.civic(cities[c],txt);need(hit and hit['rd']==i and hit['cty']==c,'physical round-trip mismatch');checks+=1
        lookupt=time.perf_counter()-t
        if not qs:qs=[('KHARKIV','KOSMICHNA')]+[(cities[c],r[0][1]) for c,r in sorted(groups.items()) if (cities[c],r[0][1])!=('KHARKIV','KOSMICHNA')]
        rows=[]
        for city,street in qs:
            t=time.perf_counter();q=s.find(city,street);dt=time.perf_counter()-t
            need(q['match'] and q['fea']['label_witnesses'],'incomplete result')
            rows.append(dict(city=city,street=street,rd=q['match']['rd'],rl=q['match']['rl_slot'],cl=q['match']['cl_slot'],edge_count=len(q['edges']),actual_glyph_anchors=len(q['fea']['label_witnesses']),actual_geometry_witnesses=len(q['fea']['geometry_witnesses']),named_slot_digest=digest(enc(q['edges'])),graphics_digest=digest(enc(q['fea'])),seconds=round(dt,6)))
        need(s.find('KHARKIV','NOT-A-REAL-STREET-029')['match'] is None,'false exact street match')
        with s.provider.open_zip1('RL',expected_sha256=b.bind('RL').sha256) as left,s.provider.open_zip1('RL',expected_sha256=b.bind('RL').sha256) as right:
            left.seek(3071);check=left.read(64);need(right.tell()==0 and at(right,3071,64)==check and len(check)==64,'independent boundary crossing')
            left.seek(-17,2);need(len(left.read(64))==17 and left.read(1)==b'' and right.tell()==3135,'EOF affected other slot')
        return dict(pin=b.pin,layout=b.layout,raw_pack_bytes=(root/'DATA.PACK').stat().st_size,logical_rl=s.size['RL'],cities=cities,all_direct_civic_lookups=checks,cold_open_seconds=round(opened-start,6),civic_seconds=round(lookupt,6),elapsed_seconds=round(time.perf_counter()-start,6),process_peak_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,queries=rows,independent_cursors_crossed_3072_boundary=True,missing_name_is_none=True),qs
def negatives(base,pa,pb):
    v,_=modules(base);reg=v.baseline(base);res=[]
    src=base/D/'omega_absolute_018/resources';sys.path.insert(0,str(src))
    try:import author_search_018 as author
    finally:sys.path.pop(0)
    need(sha(Path(author.__file__))=='8879c67b02f6e50e25a99032618e9fca3254950f4a91decbd1c1079e638425da','writer changed')
    with tempfile.TemporaryDirectory() as td_,reg.Bundle(base,pa,PINS[0]) as ba,reg.Bundle(base,pb,PINS[1]) as bb:
        td=Path(td_);v1=v.Provider(ba);v2=v.Provider(bb);members={}
        # Deliberately do not copy SEARCH, FEA.INDEX, source geometry, SQLite or manifests.
        for k in [*KINDS,'FEA','MP0']:
            p=td/k
            with v1.open_member(k) as f,p.open('xb') as out:shutil.copyfileobj(f,out)
            members[k]=(p,p.stat().st_size,ba.bind(k).sha256)
        with CrossResourceSession(base,v1) as actual:
            q=actual.find('KHARKIV','KOSMICHNA');rid=q['match']['rd'];rl=q['match']['rl_slot'];cl=q['match']['cl_slot']
        def mutated(k,physical=None,logical=None,pos=None,data=None):
            p=td/('changed-'+k+'-'+str(len(res)))
            if physical is None:
                if k=='RD':raw=bytearray(members[k][0].read_bytes())
                else:
                    with v1.open_zip1(k,expected_sha256=ba.bind(k).sha256) as zz:raw=bytearray(zz.read(zz.size))
                if data is not None:raw[pos:pos+len(data)]=data
                physical=bytes(raw) if k=='RD' else author.wrap_zip1(bytes(raw))
            p.write_bytes(physical);return (p,len(physical),sha(p))
        def run(label,mm,expected=None):
            out=td/('cohort-'+label)
            ep=reg.pack(base,out,ba.profile,ba.geometry_sha256,ba.layout,mm)
            try:
                with reg.Bundle(base,out,ep) as b,CrossResourceSession(base,v.Provider(b)) as s:got=s.find('KHARKIV','KOSMICHNA')
            except (ValueError,FileNotFoundError) as e:
                if expected is None or expected not in str(e):raise
                res.append(dict(control=label,observed=str(e),satisfied=True));return
            if expected is not None:raise AssertionError('wrongly accepted: '+label)
            need(got['edges']==q['edges'] and got['fea']==q['fea'],'metadata dependency')
            res.append(dict(control=label,observed='physical results identical without neutral data, producer FEA index or SEARCH manifest',satisfied=True))
        run('strip-all-sidecars',members)
        run('missing-rt',{k:f for k,f in members.items() if k!='RT'},'RT')
        run('invalid-root-child-directory',members|{'CT':mutated('CT',pos=95,data=struct.pack('<I',2**31))},'invalid child directory')
        run('false-rl-rd-key',members|{'RL':mutated('RL',pos=94+61*rl,data=struct.pack('<I',2**31))},'bad RL reference')
        run('false-cl-rt-offset',members|{'CL':mutated('CL',pos=94+44*cl+40,data=struct.pack('<I',2**30))},'outside')
        run('wrong-real-rd-envelope',members|{'RD':mutated('RD',pos=94+60*rid+8,data=struct.pack('<i',0))},'RD envelope differs')
        with v2.open_member('MP0') as f:wrong=f.read();run('real-mp0-of-edition-b',members|{'MP0':mutated('MP0',physical=wrong)},'unbound MP0 generation')
        with v2.open_member('CL') as f:wrong=f.read();run('real-cl-of-edition-b',members|{'CL':mutated('CL',physical=wrong)},'mixed civic edition')
    return res
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('base','passdir','out'):p.add_argument(k,type=Path)
    a=p.parse_args();base=a.base.resolve();a.out.mkdir(exist_ok=True,parents=True);passes=[];qs=None
    for l,pin in zip('ab',PINS):
        v,qs=benchmark(base,a.passdir/l/'bundle.NON_DRIVABLE',pin,qs);passes.append(v)
    need([i['named_slot_digest'] for i in passes[0]['queries']]==[i['named_slot_digest'] for i in passes[1]['queries']] and [i['graphics_digest'] for i in passes[0]['queries']]==[i['graphics_digest'] for i in passes[1]['queries']],'twin logical query discrepancy')
    receipt(a.out,'PROVIDER-BENCHMARKS-029.json',{'baseline':BASE_SHA,'runs':passes,'scope':'Fresh host read-through of existing authored historical H26 A/B; no new containers and no permissions. Peak memory is cumulative process high-water; query times include lazy per-RD directory on first find.','sidecar_consumption':False,'native':False})
    receipt(a.out,'PROVIDER-NEGATIVE-TESTS-029.json',{'baseline':BASE_SHA,'tests':negatives(base,a.passdir/'a/bundle.NON_DRIVABLE',a.passdir/'b/bundle.NON_DRIVABLE'),'scope':'repacked altered authored lab resources have fresh outer hashes; the fault must be observed during physical parse or cross-resource lookup. Not a test on a device.'})
    report_native(base,a.out)
    print('PASS: physical multi-resource queries on H26 twins, failure controls and distinct native receipts.')
if __name__=='__main__':main()
