"""Compile scoped known fields in two clean repeats of both certified physical layouts. No whole dated MP0."""
import argparse,json,tempfile
from pathlib import Path
from dated_mp0_031 import emit,readback,need
def twin(base,g,d,w,profile,out):
    if not w.is_dir() or any(w.iterdir()):raise ValueError('choose an empty private output directory')
    data=[]
    for layout in 'ab':
        parent=d/(profile+'-'+layout+'.NON_DRIVABLE.sqlite')
        need(parent.is_file(),'actual physical parent absent')
        seq=[]
        for repeat in (1,2):
            target=w/f'{profile}-{layout}-{repeat}-031.NON_DRIVABLE.sqlite'
            proof=emit(base,g,parent,target);ind=readback(base,g,parent,target)
            need(proof==ind,'independent reopen mismatch')
            seq.append(ind)
        need(seq[0]==seq[1],'clean repeat differs');data.append(seq)
    a,b=(t[0] for t in data);need(a['parent_input_sha256']!=b['parent_input_sha256'] and a['logical_sha256']==b['logical_sha256'],'incorrect claimed twins')
    out.write_text(json.dumps(dict(profile=profile,scope='LAB / NON_DRIVABLE; pre-existing O29 physical bytes independently reopened; new S5 masked-word evidence & empty S10 directory via scoped writer. Old tests not counted again.',fresh_clean_031_builds=4,known_physical_slots_per_layout=a['masked_S5'],known_empty_S10_sections_per_layout=a['actual_empty_S10_directories'],native_acceptance=False,complete_mp0=False,runs=data),indent=2,sort_keys=True)+'\n')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('geometry',type=Path);p.add_argument('spans',type=Path);p.add_argument('private_out',type=Path);p.add_argument('profile');p.add_argument('public_receipt',type=Path);a=p.parse_args();twin(a.base,a.geometry,a.spans,a.private_out,a.profile,a.public_receipt)
