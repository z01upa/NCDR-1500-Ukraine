"""Recompile ordinary wire components on the pinned fictional Terrace12 and Bridges, never real OEM media."""
import argparse,hashlib,json,sys
from pathlib import Path
def run(repo,history):
    tree=Path(repo)/'research/omega-native-open-blocker-001';h=Path(history)
    sys.path.insert(0,str(tree/'omega_absolute_021/resources'))
    import replay_resources_021 as replay
    from scale_021 import build,read
    from resource_factory_021 import compile_profile_resources,verify_profile_resources,terrace_spec,modules
    r20,r18,r17,r16=[h/('r'+str(x)) for x in (20,18,17,16)]
    replay.setup(r20,r18,r17)
    pack=modules()[0]; result={}
    for profile in ('terrace12','bridges'):
        layouts={};result[profile]={}
        for a in ('A','B'):
            if profile=='terrace12':
                blob,m,_=build(r20,12,a);road=read(r20,blob,m);spec=terrace_spec(road,12)
            else:
                blob,road=replay.bridge_road(r18,r17,r16,a);spec=pack.bridge_spec(road)
            wires,receipt=compile_profile_resources(r16,road,spec);dec,rec=verify_profile_resources(road,spec,wires)
            if receipt!=rec:raise ValueError('wire round trip')
            fp=replay.exact_civic_hash(dec)
            layouts[a]=(road,spec,wires)
            result[profile][a]={'container_sha256':hashlib.sha256(blob).hexdigest(),'resources':rec['files'],'logical_sha256':fp,'pdx_primary_secondary_rows':rec['pdx_rows'],'explicit_il_directions':rec['explicit_ildirections'],'native':False}
        if result[profile]['A']['logical_sha256']!=result[profile]['B']['logical_sha256']:raise ValueError('logical roads changed across edition')
        denied=[]
        for role in sorted(layouts['A'][2]):
            b=layouts['B'][2][role]
            if b==layouts['A'][2][role]:continue
            try:verify_profile_resources(*layouts['A'][:2],dict(layouts['A'][2],**{role:b}))
            except (ValueError,AssertionError):denied.append(role)
            else:raise ValueError('cross-edition resource wrongly accepted: '+role)
        result[profile]['unequal_b_into_a_denied']=denied
    return result
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('repo');p.add_argument('history')
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))
