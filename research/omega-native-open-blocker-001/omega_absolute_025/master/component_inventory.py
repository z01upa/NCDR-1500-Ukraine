"""Inventory preserved historical source, without classifying every experiment as a supported compiler."""
import argparse,collections,hashlib,json
from pathlib import Path
RUNTIME={'omega_absolute_023/integration/stream_store_023.py':'STABLE','omega_absolute_023/integration/map_factory_023.py':'LAB','omega_absolute_023/road/osm_index_023.py':'STABLE','omega_absolute_023/road/road_semantics_023.py':'LAB','omega_absolute_023/resources/address_topology_023.py':'LAB'}
REPLAY={'omega_absolute_021/integration/map_factory_021.py','omega_absolute_021/resources/resource_factory_021.py'}
SUPERSEDED={'omega_absolute_019/integration/map_factory_019.py','omega_absolute_020/integration/map_factory_020.py','omega_absolute_022/integration/map_factory_022.py'}
def inventory(root):
    base=Path(root)/'research/omega-native-open-blocker-001'; groups={}
    for d in sorted([*base.glob('genesis_00*'),base/'h26_process',*base.glob('map_factory_00*'),*base.glob('omega_absolute_*')]):
        if d.name=='omega_absolute_025' or not d.is_dir():continue
        entries=[]
        for f in sorted(d.rglob('*.py')):
            key=f.relative_to(base).as_posix()
            label=RUNTIME.get(key,'LAB' if key in REPLAY or f.name.startswith(('test_','replay_')) else 'SUPERSEDED' if key in SUPERSEDED else 'EXPERIMENTAL')
            entries.append([f.relative_to(d).as_posix(),label,hashlib.sha256(f.read_bytes()).hexdigest()])
        groups[d.name]={'source_files':entries,'counts':dict(collections.Counter(v[1] for v in entries))}
    return {'scope':'Python source inventory of directories present at O23, not qualification of every historical module; inherited 024 absent','classifications':{'STABLE':'Reused frozen O23 source/storage primitives, only in laboratory scope','LAB':'Current lab entrypoint or preserved regression/replay source; not OEM acceptance','EXPERIMENTAL':'Preserved, not independently qualified as a reusable runtime module in this integration','SUPERSEDED':'Superseded direct entrypoint, may be used in historical replay','BLOCKED_EXTERNAL':'Release or verification requires missing prerequisite'},'blocked':{'omega_absolute_024':'final commit, signed-off report/manifest not verified at checkout','OEM_EXECUTION':'qualified board and licensed toolchain missing'},'groups':groups}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('base');a=p.parse_args();print(json.dumps(inventory(a.base),sort_keys=True,indent=1))
