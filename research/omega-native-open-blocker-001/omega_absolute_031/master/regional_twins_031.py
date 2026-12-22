"""Decode both actual layouts per profile. Verify all bytes of the separately compiled repeat of each layout."""
import argparse,hashlib,json,os
from pathlib import Path
from sparse_assembly_031 import verify,sha
def check(repo,geometry,typed,twins,fields,name):
    eds={}
    for ed in 'ab':
        ext=[twins/f'{name}-{ed}-{n}-031.NON_DRIVABLE.sqlite' for n in (1,2)]
        if sha(ext[0])!=sha(ext[1]) or os.path.samefile(*ext):raise ValueError('repeat content differs or same file')
        x=verify(geometry,typed/f'{name}-{ed}.NON_DRIVABLE.sqlite',ext[0],fields)
        if x['native'] or x['qualified_S4_heads'] or x['profile']!=name or x['layout']!=ed:raise ValueError('scope/generation')
        eds[ed]={'decoded':x,'second_physical_repeat_separate_inode_verified_by_all_bytes_sha256':sha(ext[1])}
    a,b=[v['decoded'] for v in eds.values()]
    if a['logical_claims_sha256']!=b['logical_claims_sha256'] or a['extension_sha256']==b['extension_sha256'] or a['spans_sha256']==b['spans_sha256']:raise ValueError('not logical twins')
    return {'scope':'S5 typed bits, S10 empty direct-only terminal and independently qualified numeric words. No actual S4/witness, no complete MP0, no road permission. Mask results do not establish the unknown S5 remainder.','profile':name,'layouts':eds,'full_S4_output':False,'full_dated_MP0':False,'OEM_acceptance':False}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(k,type=Path) for k in ('repo','geometry','typed','twins','fields')];p.add_argument('name');print(json.dumps(check(**vars(p.parse_args())),indent=2,sort_keys=True))
