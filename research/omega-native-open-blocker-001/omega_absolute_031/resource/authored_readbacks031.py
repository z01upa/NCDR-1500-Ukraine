"""Two old explicit authored physical editions, fresh bytes/readback. Never substitute for dated Ukraine."""
import argparse,hashlib,json,sys
from pathlib import Path
from tempfile import TemporaryDirectory
T='research/omega-native-open-blocker-001'
def need(q,m):
    if not q:raise ValueError(m)
def run(base,helpers,work):
    sys.path.insert(0,str(base/T/'omega_absolute_021/resources'))
    import replay_resources_021 as replay,resource_factory_021 as r
    from scale_021 import build,read
    b20,b18,b17,b16=(helpers/x for x in ('20','18','17','16'));replay.setup(b20,b18,b17)
    layouts={};heard={};pins={}
    with TemporaryDirectory(dir=work) as t:
        tmp=Path(t)
        for lab in ('A','B'):
            p=tmp/lab;p.mkdir()
            blob,manifest,_=build(b20,12,lab);(p/'MP0').write_bytes(blob)
            road=read(b20,(p/'MP0').read_bytes(),manifest);spec=r.terrace_spec(road,12)
            wires,_=r.compile_profile_resources(b16,road,spec)
            for role,v in wires.items():(p/role).write_bytes(v)
            wires={role:(p/role).read_bytes() for role in wires}
            d,rec=r.verify_profile_resources(road,spec,wires)
            decks=[]
            for cat,entry in sorted(d['pdx']['categories'].items()):
                for mode,deck in enumerate(entry[-2:]):
                    for block,items in deck:
                        for row in items:
                            vals=row[:-1];edge=d['edges'][vals[8]]
                            decks.append((cat,mode,vals[0],edge['part'],edge['edge'],vals[8]))
            corners=[(owner,target,d['heads'][key]['node'],key) for owner,rows in sorted(d['corners'].items()) for target,key,label in rows]
            need(len(decks)==4 and len(corners)==16,'current fixture differs')
            heard[lab]=(decks,corners);layouts[lab]=(road,spec,wires)
            pins[lab]={'mp0_sha256':hashlib.sha256(blob).hexdigest(),'physical':{k:hashlib.sha256(v).hexdigest() for k,v in wires.items()},'logical_civic_sha256':replay.exact_civic_hash(d),'counts':{'pdx_primary_secondary':list(rec['pdx_rows']),'explicit_il':rec['explicit_ildirections'],'physical_named_s7':rec['search']['physical_named_S7']}}
        need(pins['A']['logical_civic_sha256']==pins['B']['logical_civic_sha256'] and pins['A']['mp0_sha256']!=pins['B']['mp0_sha256'],'not equivalent twins')
        diff={}
        for j,k in enumerate(('PDX_S5','IL_S4')):
            a,b=({tuple(z[:-1]):z[-1] for z in heard[v][j]} for v in ('A','B'))
            need(a.keys()==b.keys(),'semantic identities differ')
            diff[k]={'distinct_logical_bindings':len(a),'physical_key_changed':sum(a[x]!=b[x] for x in a)}
        fails={}
        for a,b in (('A','B'),('B','A')):
            road,spec,wires=layouts[a];reject=[]
            for role in ('PDX','IOF','IL','RD','CTY','RL','CT','CL','RT','TYP'):
                try:r.verify_profile_resources(road,spec,{**wires,role:layouts[b][2][role]})
                except ValueError:reject.append(role)
                else:raise AssertionError('unrejected foreign member '+role)
            fails[a]=reject
    return {'schema':'031/legacy-authored-layout-reading/1','status':'NON_DRIVABLE / NO_GO','kind':'existing authored fictional 12-parcel TERRACE, with declared civic choices and independent reader; not H26, not Ukraine, not a new format rule','editions':pins,'verified_member_substitution_refusals':fails,'logical_vs_physical':diff,'new_real_containers':0,'native':False}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(x,type=Path) for x in ('base','helpers','work')];a=p.parse_args();print(json.dumps(run(a.base,a.helpers,a.work),indent=2,sort_keys=True))
