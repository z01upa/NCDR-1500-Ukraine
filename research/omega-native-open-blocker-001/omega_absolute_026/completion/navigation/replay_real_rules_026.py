"""Compile and independently replay imported O25 per-relation source policies; no routes."""
from pathlib import Path
from contextlib import closing
from collections import Counter
import argparse,json,sqlite3,sys,hashlib
from semantic_machine_026 import compile_policy,evaluate,enc
def run(base,g):
    sys.path.insert(0,str(Path(base)/'research/omega-native-open-blocker-001/omega_absolute_025/navigation'));from source_policy import compile_from_db
    from oracle import validate
    with closing(sqlite3.connect(Path(g).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('pragma temp_store=FILE')
        # One local transient reverse index, not R scans of the whole physical table.
        db.execute('create temp table keyed(key text,parcel int,slot int,copy int,primary key(key,parcel,slot)) without rowid')
        db.execute('begin');db.execute('insert into keyed select key,parcel,slot,copy from physical');m=dict(db.execute('select k,v from meta'));counts=Counter();checks=Counter();digest=hashlib.sha256();phys=0;unmapped=0;copied=0
        for (rid,) in db.execute('select id from restrictions order by id'):
            policy=compile_from_db(db,rid);t,machine=compile_policy(policy);binding=policy['binding']['disposition']
            counts[binding]+=1
            for rule in policy['rules']:
                seq=rule['ordered_edges']
                keyrows=[]
                for k in seq:
                    rows=list(db.execute('select parcel,slot,copy from keyed where key=? order by parcel,slot',(k[:-1],)))
                    if not rows:unmapped+=1
                    phys+=len(rows);copied+=sum(r[-1] for r in rows);keyrows.append([k,rows])
                versions=[('FULL',seq)]
                if binding=='BOUND_ORDERED_VIA_WAY':versions.append(('TRUNCATED',seq[:1]+seq[2:]))
                for kind,s in versions:
                    q=dict(schema='omega025/sequence/1',complete_history=True,legs=[dict(edge=k,start=0,end=1000000) for k in s]);o=evaluate(t,machine,q);v=validate(policy,q)
                    assert o['status']==v['status'] and o['status'] in ('HELD','BLOCKED') and not o['road_permissions']
                    checks[(binding,rule['mode'],kind,o['status'])]+=1
                    digest.update(enc([rid,rule['mode'],kind,seq,keyrows,o['status']]))
    return dict(scope='Actual typed OSM binding; physical addresses are neutral parcel slots, NOT Siemens S5 identities or FF permissions.',geometry_sha256=m['geometry_sha256'],source_sha256=m['source_sha256'],relation_count=sum(counts.values()),dispositions=dict(counts),checks={'/'.join(k):v for k,v in checks.items()},neutral_physical_occurrences=phys,replica_occurrences=copied,missing_neutral_key=unmapped,decision_stream_sha256=digest.hexdigest(),native_encoding_confirmed=0,road_permissions=0,real_routes=0)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('base');p.add_argument('geometry');a=p.parse_args();print(json.dumps(run(a.base,a.geometry),sort_keys=True,indent=2))
