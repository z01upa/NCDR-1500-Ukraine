"""Join previously independent pedestrian transfer evidence to private current civic claims; never emit S8."""
from contextlib import closing
from pathlib import Path
import argparse,hashlib,importlib.util,json,os,sqlite3,sys,tempfile
import address_index as a
def build(repo,source,civic,output):
    op=Path(output)
    if os.path.lexists(op):raise FileExistsError(op)
    o23=Path(repo)/'research/omega-native-open-blocker-001/omega_absolute_023'
    src_sha='a60a488a1b9ca568bcbed72b86eb8b495fe2afbdad873db458cdb9dfdf2c7748'
    history=json.loads((o23/'resource_audits/KHARKIV-TRANSFER-CANDIDATES-023.json').read_text())
    m=a.verify(civic,src_sha)
    if history.get('source_sha256')!=src_sha or history.get('private_candidate_ledger_sha256')!='a0d024dca82a9922aed1fd8adb39d4a7f0190318423627ca6e4cc7c863c65528' or m['bbox_e7'] is not None:raise ValueError('pinned legacy regional scope required')
    sys.path.insert(0,str(o23/'resources'));sys.path.insert(0,str(o23/'resource_audits'))
    import address_topology_023 as at
    import address_transfer_023 as tr
    with closing(a.ro(source)) as db, tempfile.TemporaryDirectory(dir=op.parent) as td, closing(a.ro(civic)) as claims:
        sr=json.loads(db.execute("SELECT value FROM manifest WHERE key='receipt'").fetchone()[0])
        if sr['source_sha256']!=src_sha or m['source_index_sha256']!=sr['index_sha256']:raise ValueError('edition mismatch')
        tmp=Path(td)/'transfer.sqlite'
        with closing(sqlite3.connect(tmp)) as out:
            out.execute('CREATE TABLE review(kind TEXT,id INTEGER,entrance INTEGER,footway INTEGER,transfer INTEGER,junction INTEGER,road INTEGER,PRIMARY KEY(kind,id,entrance,footway,transfer,junction,road)) WITHOUT ROWID')
            out.execute('CREATE TABLE manifest(k TEXT PRIMARY KEY,v TEXT) WITHOUT ROWID')
            at.scan(db)
            def put(row):
                city_record=claims.execute("SELECT 1 FROM entries WHERE kind=? AND id=? AND category='address'",row[:2]).fetchone()
                if city_record is None:raise ValueError('candidate not a typed current civic claim')
                out.execute('INSERT INTO review VALUES(?,?,?,?,?,?,?)',row)
            t=tr.inspect_transfers(db,candidate_sink=put)
            if t['private_candidate_ledger_sha256']!=history['private_candidate_ledger_sha256'] or t['counts']!=history['counts']:raise ValueError('not the pinned evidence cohort')
            result={'schema':'omega025-joined-pedestrian-evidence/1','source_sha256':src_sha,'address_digest':m['entry_digest'],'candidate_rows':t['candidate_rows'],'distinct_address_objects':t['counts']['candidate_address_objects'],'single_chain':t['counts']['single_combination_address_objects'],'multiple_chains':t['counts']['addresses_with_multiple_door_transfer_rd_combinations'],'chain_sha256':t['private_candidate_ledger_sha256'],'PEDESTRIAN_CONNECTION':'SOURCE_TOPOLOGICAL_CANDIDATE_ONLY','VEHICLE_ACCESS':'UNCONFIRMED','POSITION_CONFIRMED':'UNCONFIRMED','SIDE_CONFIRMED':'UNCONFIRMED','OEM_ENCODING_CONFIRMED':'UNCONFIRMED','route_targets':0,'real_s8':0}
            out.execute('INSERT INTO manifest VALUES(?,?)',('receipt',a.canon(result)));out.commit()
        with closing(a.ro(tmp)) as check:
            if a.rows_hash(check,'SELECT * FROM review ORDER BY kind,id,entrance,footway,transfer,junction,road')!=result['chain_sha256']:raise ValueError('postwrite ledger digest')
        os.link(tmp,op)
    return result
def lookup(path,kind,oid):
    if kind not in ('way','node','relation') or type(oid) is not int or oid<=0:raise ValueError('typed OSM ID required')
    with closing(a.ro(path)) as db:
        r=json.loads(db.execute("SELECT v FROM manifest WHERE k='receipt'").fetchone()[0])
        if r['schema']!='omega025-joined-pedestrian-evidence/1' or r['source_sha256']!='a60a488a1b9ca568bcbed72b86eb8b495fe2afbdad873db458cdb9dfdf2c7748' or r['chain_sha256']!='a0d024dca82a9922aed1fd8adb39d4a7f0190318423627ca6e4cc7c863c65528' or a.rows_hash(db,'SELECT * FROM review ORDER BY kind,id,entrance,footway,transfer,junction,road')!=r['chain_sha256']:raise ValueError('wrong transfer cohort')
        n=db.execute('SELECT COUNT(*) FROM review WHERE kind=? AND id=?',(kind,oid)).fetchone()[0]
        return {'review_chains':n,'status':'PEDESTRIAN_CONNECTION_CANDIDATE' if n else 'NO_REVIEW_CHAIN','vehicle_access':'UNCONFIRMED','route_target':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='action',required=True);b=s.add_parser('build')
    for k in ('repo','source','civic','output'):b.add_argument(k)
    q=s.add_parser('lookup');q.add_argument('path');q.add_argument('kind');q.add_argument('oid',type=int)
    kw=vars(p.parse_args());op=kw.pop('action');print(a.canon(globals()[op](**kw)))
