"""Actual lower-level failures on private copies of dated Pisochyn LAB inputs.
Recomputed local manifest hashes are not allowed to conceal altered source/physical relations."""
from pathlib import Path
from contextlib import closing
import argparse,json,sqlite3,tempfile,shutil,struct
from factory_029 import enc,need,pin,ro
from relocate_s7_029 import execute
def controls(repo,geo,fields,search,typed,good):
    repo,geo,fields,search,typed,good=map(Path,(repo,geo,fields,search,typed,good))
    init={p.name:pin(p) for p in good.iterdir() if p.is_file()}
    first=json.loads((good/'DIRECTORY.json').read_bytes())[0][0];slot=struct.unpack_from('<H',(good/'S7.spans').read_bytes())[0]
    with tempfile.TemporaryDirectory() as tmp:
        tmp=Path(tmp);reasons={}
        for test in ['changed_metric','typed_xy_disagrees','falsely_held_named_edge','bad_directory_offset','wrong_source_street_owner']:
            t=tmp/test;t.mkdir();s=search;f=typed
            if test in ('changed_metric','typed_xy_disagrees','falsely_held_named_edge'):
                f=t/'copy.sqlite';shutil.copyfile(typed,f)
                with closing(sqlite3.connect(f)) as db:
                    if test=='falsely_held_named_edge':
                        key=db.execute('select key from slots where parcel=? and slot=?',(first,slot)).fetchone()[0]
                        db.execute('delete from slots where key=?',(key,));db.execute("insert into holds values(?,'COLLAPSED_E5_KEEP_LOGICAL')",(key,))
                    else:
                        row=bytearray(db.execute('select span5 from pages where parcel=?',(first,)).fetchone()[0])
                        off=8*slot+(4 if test=='changed_metric' else 0);fmt='<I' if test=='changed_metric' else '<H';v=struct.unpack_from(fmt,row,off)[0];struct.pack_into(fmt,row,off,v^1)
                        db.execute('update pages set span5=? where parcel=?',(row,first))
                    db.commit()
            else:
                s=t/'civic';shutil.copytree(search,s);m=json.loads((s/'EDITION.json').read_bytes())
                if test=='bad_directory_offset':
                    key='S7-spans.json';z=json.loads((s/key).read_bytes());z[0][1]+=1;(s/key).write_bytes(enc(z))
                else:
                    key='unicode-source.private.json';z=json.loads((s/key).read_bytes());z[0]['city_id']+=9999;(s/key).write_bytes(enc(z))
                m['files'][key]=pin(s/key);(s/'EDITION.json').write_bytes(enc(m))
            target=t/'snapshot.NON_DRIVABLE'
            try:execute(repo,geo,fields,s,f,target)
            except (ValueError,KeyError,IndexError,sqlite3.Error) as e:reasons[test]=str(e)
            else:raise AssertionError('unexpected acceptance: '+test)
            need(not target.exists(),'partial candidate published')
        need(init=={p.name:pin(p) for p in good.iterdir() if p.is_file()},'previous generation changed')
        return {'profile':'pisochyn','negative_results':reasons,'active_bytes_unchanged':True,'previous_s7_sha256':init['S7.spans'],'published_failed_outputs':0,'synthetic_changes_only_on_private_lab_copies':True}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('repo','geo','fields','search','typed','good'):p.add_argument(k)
    print(enc(controls(**vars(p.parse_args()))).decode(),end='')
