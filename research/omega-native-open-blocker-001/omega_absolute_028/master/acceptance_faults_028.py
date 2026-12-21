"""Content-level fault controls against authored LAB files; synthetic modifications never leave temporary storage."""
import argparse, contextlib, io, json, sqlite3, struct, sys, tempfile
from pathlib import Path
from factory_028 import P,check,provider_mod,sh,enc,digest,catalog,independent,admit,mp0
def run(base,arc,geo,w,out):
    v,reg=provider_mod(base)
    root=w/'a/bundle.NON_DRIVABLE';pin=sh(root/'OFFLINE-EDITION.json');root2=w/'b/bundle.NON_DRIVABLE'
    out.mkdir(exist_ok=False);dbp=out/'store.sqlite';admit(base,arc,geo,root,pin,dbp)
    def previous():
        with contextlib.closing(sqlite3.connect(dbp.resolve().as_uri()+'?mode=ro',uri=True)) as db:
            return db.execute('select pin from active where slot=?',('detached-format-components/028/full-h26-lab',)).fetchone()[0]
    cases={}
    def refuse(name,fn,needle=None):
        try:fn()
        except (ValueError,IndexError,FileNotFoundError,struct.error) as ex:
            if needle:check(needle in str(ex),'wrong refusal in '+name+': '+str(ex))
            check(previous()==pin,'previous active generation changed after '+name)
            cases[name]=str(ex);return
        raise AssertionError('accepted invalid laboratory fixture: '+name)
    m=(w/'roads/B.COMPLETE.NON_DRIVABLE.mp0lab').read_bytes();rows=catalog(m);r=rows[0];start=r[4];check(r[5]==r[6],'fault fixture needs stored B pages')
    def read(bb):return v.Reader(lambda:io.BytesIO(bb),len(bb),rd_count=2976)
    refuse('truncated_complete_mp0',lambda:read(m[:-1]))
    b=bytearray(m);struct.pack_into('<I',b,114+16,start+1);refuse('parcel_extent_overlap_or_gap',lambda:read(b))
    b=bytearray(m);struct.pack_into('<H',b,114+20,r[5]-1);refuse('false_uncompressed_length',lambda:read(b))
    b=bytearray(m);struct.pack_into('<H',b,start+4*5,0);refuse('missing_S5_section',lambda:read(b).page(0))
    # A physically valid changed scalar is still unacceptable in the reference-matched generation.
    rr=struct.unpack_from('<H',m,start+4*5)[0];b=bytearray(m);b[start+rr+10]^=1
    p=out/'changed.NON_DRIVABLE.mp0lab';p.write_bytes(b)
    refuse('changed_S5_metric_rehashed_candidate',lambda:mp0(base,arc,geo,p),'logical fields')
    with reg.Bundle(base,root,pin) as bb:
        source={}
        for k in bb.keys():
            p=out/(k+'.member')
            with bb.open(k) as f,p.open('xb') as g:
                while z:=f.read(1<<20):g.write(z)
            source[k]=p
    def try_mod(keychange,name,needle):
        pp=dict(source)
        for k,thing in keychange.items():
            if thing is None:pp.pop(k);continue
            p=out/(name+'-'+k+'.member');p.write_bytes(thing);pp[k]=p
        bundle=out/(name+'.NON_DRIVABLE')
        h=reg.pack(base,bundle,'historical-h26',sh(geo),'a',{k:(v,v.stat().st_size,sh(v)) for k,v in pp.items()})
        refuse(name,lambda:admit(base,arc,geo,bundle,h,dbp),needle)
    try_mod({'FEA':None},'missing_physical_FEA','missing or unknown component')
    binfo=json.loads((w/'b/search.NON_DRIVABLE/SEARCH.json').read_bytes())
    try_mod({'SEARCH':enc(binfo)},'foreign_physical_edition','foreign producer lineage')
    def fmod(name,change,needle):
        q=json.loads(source['FEA.INDEX'].read_bytes());change(q);try_mod({'FEA.INDEX':enc(q)},name,needle)
    fmod('invented_vehicle_permission',lambda q:q.update(permissions_added=1),'promotion')
    fmod('copy_promoted_to_traversable_seam',lambda q:q.update(native_interparcel_transitions=1),'unsupported topological transition')
    fmod('label_at_unrelated_geographic_anchor',lambda q:q['search'][0]['anchor'].__setitem__(0,q['search'][0]['anchor'][0]+1),'wrong physical label')
    fmod('missing_source_to_label_dependency',lambda q:q['search'].pop(),'missing FEA search dependency')
    return dict(rows=cases,refused=len(cases),preserved_active_sha256=previous(),test_scope='5 direct MP0 content + 6 independently resealed whole-generation admission cases; no native test or new road permission',historical_transaction_controls='OMEGA026/027; not counted as new')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('repo','archive','geo','clean_build','private_fault_work'):p.add_argument(n,type=Path)
    a=p.parse_args();print(json.dumps(run(a.repo,a.archive,a.geo,a.clean_build,a.private_fault_work),sort_keys=True,indent=2))
