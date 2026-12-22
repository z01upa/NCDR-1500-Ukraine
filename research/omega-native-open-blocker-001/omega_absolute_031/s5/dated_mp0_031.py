"""Produce actual empty S10 offset tables and masked S5 word projections for qualified O29 direct-edge parcels.
This author LAB transport is not a Siemens MP0. Unassigned bits absent, never written as road permissions.
"""
import argparse, contextlib,hashlib,itertools,json,os,sqlite3,struct,sys,tempfile
from pathlib import Path
D='research/omega-native-open-blocker-001'
SCOPE='031/direct-only/S10-directory-and-S5-known-bits/LAB_NON_DRIVABLE'
def need(v,s):
    if not v:raise ValueError(s)
def module(base):
    sys.path.insert(0,str((base/D/'omega_absolute_029/mp0').resolve()))
    import dated_mp0_029 as old
    return old
def fp(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def readonly(path):
    need(not any(Path(str(path)+s).exists() for s in ('-wal','-journal')),'unsealed sqlite')
    return contextlib.closing(sqlite3.connect(path.resolve(strict=True).as_uri()+'?mode=ro&immutable=1',uri=True))
def empty_directory(count):
    need(type(count) is int and count==0,'shaped geometry not qualified for this component')
    # n records: n+1 offsets, each u16, relative to section start. n=0 leaves only the terminal.
    return struct.pack('<H',2*(count+1))
def provenance(base,geo,oldfile):
    # Exact O29 full-profile bytes carry the original deep receipt; never rerun it merely to count it again.
    # New O31 data are always independently read against physical slots and actual O25 source IDs below.
    src=base/D/'omega_absolute_029/mp0/DATED-MP0-BUILDS-029.json'
    need(fp(src)=='f79bae0d8a9e246bed57a9978a94b243bcf0ae0f0e7051527536f34c2ff3d482','historical deep receipts changed')
    original=fp(oldfile);gh=fp(geo)
    for layouts in json.loads(src.read_text()).values():
        for runs in layouts.values():
            for r in runs:
                if r['file_sha256']==original:
                    need(gh==r['geometry'] and r['complete_mp0'] is False,'source mismatch or wrong status')
                    return {**r,'baseline_verification':'MATCHED_PRIOR_DEEP_RECEIPT_NOT_NEW_TEST'}
    return {**module(base).verify(base,geo,oldfile),'baseline_verification':'FRESH_DEEP_READ_OF_STAGED_O29_SOURCE_FIELDS'}
def emit(base,geo,oldfile,target):
    receipt=provenance(base,geo,oldfile)
    need(target.name.endswith('.NON_DRIVABLE.sqlite') and not os.path.lexists(target),'new explicit private target required')
    with tempfile.TemporaryDirectory(dir=target.parent) as td,readonly(oldfile) as w:
        stage=Path(td)/'private.sqlite'
        with contextlib.closing(sqlite3.connect(stage)) as db:
            db.executescript("create table inputs(k text primary key,v text not null) without rowid; create table masked_s5_s10(parcel integer primary key,nS5 integer not null,known_mask integer not null,known_values_le16 blob not null,nS10 integer not null,s10 blob not null);")
            db.executemany('insert into inputs values(?,?)',sorted(dict(scope=SCOPE,source_geometry=receipt['geometry'],partial_sha256=receipt['file_sha256'],logical_identity=receipt['logical_sha256'],layout=receipt['layout']).items()))
            for p,fields,ordinals in w.execute('select parcel,typebits,span5 from pages order by parcel'):
                need(len(ordinals)==4*len(fields) and len(fields)>0 and not len(fields)%2,'inconsistent physical slot count')
                words=[v for v, in struct.iter_unpack('<H',fields)]
                need(all((v&0x3000)==v for v in words),'unexpected claimed bits in prior partial')
                n10=0 # pinned O25 geometry emits consecutive source node pairs; O29 verify holds missing/collapsed records.
                db.execute('insert into masked_s5_s10 values(?,?,?,?,?,?)',(p,len(words),0xb000,b''.join(struct.pack('<H',v) for v in words),n10,empty_directory(n10)))
            db.commit()
        fresh=readback(base,geo,oldfile,stage,receipt);os.link(stage,target);return fresh
def readback(base,geo,oldfile,target,prior=None):
    r=prior or provenance(base,geo,oldfile)
    counts={'parcels':0,'masked_S5':0,'actual_empty_S10_directories':0,'newly_claimed_LAB_shape_absent_bits':0}
    actual=hashlib.sha256()
    with readonly(oldfile) as w,readonly(geo),readonly(target) as db:
        w.execute("attach database ? as geometry",(geo.resolve(strict=True).as_uri()+"?immutable=1&mode=ro",))
        im=dict(db.execute('select k,v from inputs'))
        need(im==dict(scope=SCOPE,source_geometry=r['geometry'],partial_sha256=r['file_sha256'],logical_identity=r['logical_sha256'],layout=r['layout']),'scope, generation, source, or layout mismatch')
        parcels={t[0] for t in w.execute('select parcel from pages')};found=set()
        for p,n,mask,values,n10,body in db.execute('select * from masked_s5_s10 order by parcel'):
            need(p in parcels and p not in found,'parcel identity');found.add(p)
            # Independent offset + count reading. Specifically reject an absent directory as well as extraneous bytes.
            need(n10==0 and len(body)==2 and int.from_bytes(body,'little')==len(body),'invalid empty S10 directory')
            need(mask==45056 and n>0 and len(values)==2*n,'extension of unknown bits or wrong slot count')
            typed,spans=w.execute('select typebits,span5 from pages where parcel=?',(p,)).fetchone()
            need(len(typed)==2*n and len(spans)==8*n,'prior physical extent')
            nodes={(domain,slot):node for domain,slot,node in w.execute('select foreign_bit,slot,node from nodes where parcel=?',(p,))}
            q="select x.slot,x.key,s.a,s.b from slots x join geometry.segments s on x.key=s.key where x.parcel=? order by x.slot"
            observed=0
            for idx,key,a,b in w.execute(q,(p,)):
                need(idx==observed,"unexpected source or slot order");observed+=1
                flags=int.from_bytes(values[2*idx:2*idx+2],'little');need(not flags&~mask and not flags&0x8000,'unqualified shape/unknown emitted bit')
                u=int.from_bytes(spans[8*idx:8*idx+2],'little');v=int.from_bytes(spans[8*idx+2:8*idx+4],'little')
                
                need((nodes.get(((flags>>12)&1,u)),nodes.get(((flags>>13)&1,v)))==(a,b) and flags==int.from_bytes(typed[2*idx:2*idx+2],'little'),'typed source endpoints / previous physical namespace')
            need(observed==n,'missing source edge in materialized join')
            actual.update(p.to_bytes(4,'little'));actual.update(mask.to_bytes(2,'little'));actual.update(values);actual.update(body)
            counts['parcels']+=1;counts['masked_S5']+=n;counts['newly_claimed_LAB_shape_absent_bits']+=n;counts['actual_empty_S10_directories']+=1
        need(found==parcels and counts['parcels']==r['pages'] and counts['masked_S5']==r['physical_spans'],'missing physical parcel/slot or lost source key')
    return dict(scope=SCOPE,baseline_verification=r['baseline_verification'],source_geometry=r['geometry'],profile=r['profile'],layout=r['layout'],parent_input_sha256=r['file_sha256'],logical_sha256=r['logical_sha256'],extension_file_sha256=fp(target),extension_physical_sha256=actual.hexdigest(),holds=r.get('COLLAPSED_E5_KEEP_LOGICAL',0)+r.get('HOLD_DISTINCT_FOREIGN_IDS_AT_ONE_S2_XY',0),**counts,complete_dated_mp0=False,native_acceptance=False,new_road_permissions=0)
def main():
    q=argparse.ArgumentParser(description=__doc__);q.add_argument('action',choices=['build','readback']);q.add_argument('base',type=Path);q.add_argument('geometry',type=Path);q.add_argument('o29_partial',type=Path);q.add_argument('output',type=Path);a=q.parse_args()
    r=(emit if a.action=='build' else readback)(a.base,a.geometry,a.o29_partial,a.output);print(json.dumps(r,sort_keys=True,indent=2))
if __name__=='__main__':main()
