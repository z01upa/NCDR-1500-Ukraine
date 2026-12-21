"""Test errors through real public entry points, using only private temporary copies."""
import argparse,hashlib,json,shutil,sqlite3,tempfile
from pathlib import Path
from compile_028 import build as complete, original, compare, js
from seam_fields_028 import verify
def faults(base,archive,geo,owner,src,twins):
    results={}
    def reject(tag,call):
        try:call()
        except (ValueError,IndexError,KeyError) as e:results[tag]={'rejected':True,'reason':str(e)}
        else:raise AssertionError('unexpectedly accepted '+tag)
    r,orig=original(base)
    with tempfile.TemporaryDirectory() as d:
        root=Path(d)
        for tag,change in (
         ('different_edition_label',"update meta set v='b' where k='layout'"),
         ('invented_native_transition',"update meta set v='1' where k='stock_transitions'"),
         ('mix_generation_hash',"update meta set v=printf('%064d',0) where k='owner_build'"),
         ('typed_peer_changed','update links set other=parcel where (parcel,slot)=(select parcel,slot from links limit 1)'),
         ('unqualified_hold',"update held set why='assume_not_needed'"),
         ('geometry_metric_zeroed',"update pages set geometry=zeroblob(length(geometry)) where parcel=(select min(parcel) from pages)"),
         ('type_mask_missing',"update pages set typemask=zeroblob(length(typemask)) where parcel=(select min(parcel) from pages)"),
         ('arbitrary_drop','delete from links where (parcel,slot)=(select parcel,slot from links limit 1)')):
            dbpath=root/(tag+'.sqlite');shutil.copyfile(src,dbpath)
            db=sqlite3.connect(dbpath);db.execute(change);db.commit();db.close()
            reject(tag,lambda:verify(base,geo,dbpath,owner))
        wrong=root/'unapproved';wrong.write_text('not an authorized source')
        reject('transfer_historic_controls_to_unqualified_source',lambda:complete(base,archive,wrong,owner,root/'out'))
        if (root/'out').exists():raise AssertionError('partial published')
        blob=bytearray((Path(twins)/'A.COMPLETE.NON_DRIVABLE.mp0lab').read_bytes())
        reject('full_container_eof_truncated',lambda:r.parse_mp0(bytes(blob[:-1]),2976))
        blob[114+16:114+20]=bytes(4)
        reject('parcel_points_inside_header',lambda:r.parse_mp0(bytes(blob),2976))
    return {'schema':'omega028/field-faults/1','faults':results,'native_acceptance':False}
if __name__=='__main__':
    ap=argparse.ArgumentParser();[ap.add_argument(k,type=Path) for k in ('base','archive','geo','owner','seams','complete_twins')];a=ap.parse_args();print(js(faults(a.base,a.archive,a.geo,a.owner,a.seams,a.complete_twins)).decode(),end='')
