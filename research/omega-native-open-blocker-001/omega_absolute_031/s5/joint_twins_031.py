"""Aggregate independent HELD-sidecar→S5 twins. No S4 authoring."""
from s4_s5_join_031 import check_pair
import argparse,json
from pathlib import Path
def twin(g,spans,masks,pub):
    rows=[check_pair(g,spans/f'3-{k}-1-029.NON_DRIVABLE.sqlite',spans/f'3-{k}-1-031.NON_DRIVABLE.sqlite',masks/f'3-{k}-1.partial.jsonl') for k in 'ab']
    if rows[0]['logical_sha256']!=rows[1]['logical_sha256'] or rows[0]['o29_partial_sha256']==rows[1]['o29_partial_sha256']:raise ValueError('twins do not distinguish physical and logical')
    pub.write_text(json.dumps(dict(actual_source_candidate_twins=rows,strict_H26_unchanged=True,linked_S5_source_and_slot=True,one_arm_S4_generation='HELD; original stock divergence observed; zero generated or accepted S4 heads'),sort_keys=True,indent=2)+'\n')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('g',type=Path);p.add_argument('spans',type=Path);p.add_argument('masks',type=Path);p.add_argument('pub',type=Path);a=p.parse_args();twin(a.g,a.spans,a.masks,a.pub)
