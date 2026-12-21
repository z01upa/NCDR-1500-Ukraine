"""Replay the independently pinned MF003 offline decoder on the original strict H26 LAB transaction, not native Atlas."""
from __future__ import annotations
import argparse, collections, hashlib, importlib.util, json, sys, zipfile
from pathlib import Path

def verify(repo,transaction):
    path=Path(repo)/'research/omega-native-open-blocker-001/map_factory_003/atlas_mf3.py'; pin='050e74ef1280957ab3377ca57044febd09f26e05b7b45f1e33c260e030e039ae'
    if hashlib.sha256(path.read_bytes()).hexdigest()!=pin:raise ValueError('wrong decoder recipe')
    sp=importlib.util.spec_from_file_location('atlas_mf3_025_pinned',path); m=importlib.util.module_from_spec(sp);sys.modules[sp.name]=m;sp.loader.exec_module(m)
    with zipfile.ZipFile(transaction) as z:
        pre='H26-METRIC.NON_DRIVABLE/'
        def one(name,size,pin):
            name=pre+name
            if len([x for x in z.infolist() if x.filename==name])!=1 or z.getinfo(name).file_size!=size:raise ValueError('unexpected member')
            v=z.read(name)
            if m.digest(v)!=pin:raise ValueError('mixed strict H26 transaction')
            return v
        fea=one('disabled/DUAL.NON_DRIVABLE.fealab',1750731,m.FEA_SHA)
        mp=one('disabled/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab',1577462,m.MP0_SHA)
        cw=one('private/FINAL-CROSSWALK.private.json',11000729,m.CROSS_SHA)
    shapes,phys=m.graph_shapes(mp,cw,Path(repo)); prev=shapes;stats=[]
    for i,(desc,features,facts) in enumerate(m.levels(fea)):
        got=collections.Counter(x.unordered for x in features)
        if got-prev or (i==0 and got!=prev):raise ValueError('FEA multiset differs from MP0 or its previous level')
        stats.append({'level':i,'records':len(features),'distinct_shapes':len(got),'end_crosses_owner_cell':facts['end_in_another_cell'],'maximum_cell_index_gap':facts['maximum_cell_index_gap']})
        prev=got
    return dict(scope='Type-20 strict historical H26, not a validator of every FEA kind',mp0_sha256=m.MP0_SHA,fea_sha256=m.FEA_SHA,decoder_sha256=pin,logical_s5=shapes.total(),physical_s5=len(phys),levels=stats,native_atlas=False,coverage='Exact unoriented L0 shape multiset; nested higher levels, not routability or FEA text.')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('repo');p.add_argument('transaction');a=p.parse_args();print(json.dumps(verify(a.repo,a.transaction),sort_keys=True))
