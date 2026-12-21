"""Exercise new joined-typing contract on actual author LAB output, never an OEM consumer."""
from pathlib import Path
import argparse,collections,hashlib,json,shutil,sqlite3,struct,tempfile
from dated_mp0_029 import fp,verify
def run(base,geo,edition,work):
    state=fp(edition);log={}
    for mode in ('endpoint_id','metric','external_domain','missing_peer','promote_scope','missing_hold'):
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            sample=Path(tmp)/'test.NON_DRIVABLE.sqlite';shutil.copyfile(edition,sample)
            with sqlite3.connect(sample) as db:
                if mode=='endpoint_id':
                    row=db.execute('select parcel,slot from nodes where foreign_bit=0 limit 1').fetchone()
                    db.execute('update nodes set node=-1 where parcel=? and foreign_bit=0 and slot=?',row)
                elif mode in ('metric','external_domain'):
                    page,span,flags=db.execute('select parcel,span5,typebits from pages where n2>0 limit 1').fetchone();span,flags=bytearray(span),bytearray(flags)
                    if mode=='metric':span[4]^=1;db.execute('update pages set span5=? where parcel=?',(bytes(span),page))
                    else:flags[0]^=1;db.execute('update pages set typebits=? where parcel=?',(bytes(flags),page))
                elif mode=='missing_peer':
                    row=db.execute('select parcel,slot from slots where other is not null limit 1').fetchone();db.execute('delete from slots where parcel=? and slot=?',row)
                elif mode=='promote_scope':db.execute("update meta set v='OEM_ACCEPTED' where k='scope'")
                else:db.execute('delete from holds where key=(select min(key) from holds)')
            try:verify(base,geo,sample)
            except ValueError as e:log[mode]=str(e)
            else:raise AssertionError(mode+' did not reject the faulty package')
    if fp(edition)!=state:raise AssertionError('clean generation was modified')
    return dict(sha256_original_unchanged=state,expected_rejections=log,native_tests=0)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('base','geometry','edition','work'):p.add_argument(k,type=Path)
    print(json.dumps(run(*vars(p.parse_args()).values()),sort_keys=True,indent=2))
