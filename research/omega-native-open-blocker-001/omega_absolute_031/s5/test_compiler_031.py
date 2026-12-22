"""Actual pinned dated O25 geometry, staged A/B + clean repeat; holds and rejection controls. Counts only."""
import argparse,collections,hashlib,json,shutil,sqlite3
from pathlib import Path
from dated_mp0_031 import module,emit,readback,need,empty_directory,fp
def stage(base,geo,work,pub):
    old=module(base);arr=[]
    for scope in (1,3):
        for layout in 'ab':
            for run in (1,2):
                name=f'{scope}-{layout}-{run}';o=work/(name+'-029.NON_DRIVABLE.sqlite');t=work/(name+'-031.NON_DRIVABLE.sqlite')
                prior=old.build(base,geo,layout,o,scope);ext=emit(base,geo,o,t);ind=readback(base,geo,o,t)
                need(ext==ind and prior['file_sha256']==ext['parent_input_sha256'],'independent reopen')
                arr.append({'staged_adjacent_parcels':scope,'clean_run':run,'result':ext})
        rows=[j['result'] for j in arr if j['staged_adjacent_parcels']==scope]
        need(rows[0]==rows[1] and rows[2]==rows[3],'clean physical reproduction failure')
        need(rows[0]['logical_sha256']==rows[2]['logical_sha256'] and rows[0]['parent_input_sha256']!=rows[2]['parent_input_sha256'],'non-equivalent twins')
    o=work/'3-a-1-029.NON_DRIVABLE.sqlite';t=work/'3-a-1-031.NON_DRIVABLE.sqlite';neg={}
    for k,stmt in {'missing_empty_directory':"update masked_s5_s10 set s10=x'' where parcel=(select min(parcel) from masked_s5_s10)",'spurious_terminal_offset':"update masked_s5_s10 set s10=x'0000' where parcel=(select min(parcel) from masked_s5_s10)",'write_unknown_bits':"update masked_s5_s10 set known_mask=65535",'set_shape_with_no_shape_rows':"update masked_s5_s10 set known_values_le16=cast(x'00a0'||substr(known_values_le16,3) as blob) where parcel=(select min(parcel) from masked_s5_s10)"}.items():
        mutant=work/(k+'.NON_DRIVABLE.sqlite');shutil.copyfile(t,mutant)
        db=sqlite3.connect(mutant);db.execute(stmt);db.commit();db.close()
        try:readback(base,geo,o,mutant)
        except ValueError as ex:neg[k]=str(ex)
        else:raise AssertionError(k)
    try:readback(base,geo,work/'3-b-1-029.NON_DRIVABLE.sqlite',t)
    except ValueError as ex:neg['correct_source_foreign_physical_edition']=str(ex)
    else:raise AssertionError('foreign edition accepted')
    try:empty_directory(1)
    except ValueError as ex:neg['interior_source_not_supported']=str(ex)
    else:raise AssertionError('unproven shape accepted')
    pub.write_text(json.dumps({'scope':'LAB / NON_DRIVABLE; private real output tables reread and checked against pinned O25 source and O29 physicals. No firmware or native run.','runs':arr,'negative_controls':neg,'unchanged_verified_output_after_rejections':readback(base,geo,o,t)['extension_file_sha256']==fp(t)},sort_keys=True,indent=2)+'\n')
if __name__=='__main__':
    q=argparse.ArgumentParser();q.add_argument('base',type=Path);q.add_argument('geometry',type=Path);q.add_argument('work',type=Path);q.add_argument('public_receipt',type=Path);a=q.parse_args();stage(a.base,a.geometry,a.work,a.public_receipt)
