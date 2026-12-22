"""Summarize new partial output only. Do not add up overlapping windows or promote complete resources."""
import argparse,hashlib,json
from pathlib import Path
PROFILES=('pisochyn','kharkiv','dnipro','kryvyi-rih','multiregion-windows')
def review(p):
    result={}
    for x in PROFILES:
        q=p/f'FULL-S5-PARTIAL-{x.upper()}-031.json';a=json.loads(q.read_text());A,Ar=a['runs'][0];B,Br=a['runs'][1]
        assert a['profile']==x and A==Ar and B==Br and not a['complete_mp0'] and not a['native_acceptance']
        assert (A['layout'],B['layout'])==('a','b') and A['extension_file_sha256']!=B['extension_file_sha256']
        for k in ('parcels','masked_S5','logical_sha256','holds','new_road_permissions','actual_empty_S10_directories','source_geometry'):assert A[k]==B[k]
        assert A['parcels']==A['actual_empty_S10_directories'] and A['new_road_permissions']==0
        result[x]={'partial_S5_per_layout':A['masked_S5'],'empty_S10_sections_per_layout':A['actual_empty_S10_directories'],'logical_source_keys_held_once_by_parent':A['holds'],'clean_new_builds':4,'logical_sha256':A['logical_sha256'],'file_A_sha256':A['extension_file_sha256'],'file_B_sha256':B['extension_file_sha256'],'receipt_sha256':hashlib.sha256(q.read_bytes()).hexdigest()}
    return dict(scope='Fresh partial masked-field and empty-directory emission; not a complete S5 record, MP0 or OEM acceptance. City windows overlap the combined profile; never sum as unique coverage.',profiles=result,total_clean_031_extension_builds=20,complete_MP0_added=0,native_opened=0,road_permissions_added=0)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('aggregates',type=Path);p.add_argument('out',type=Path);a=p.parse_args();a.out.write_text(json.dumps(review(a.aggregates),sort_keys=True,indent=2)+'\n')
