"""Dated LAB integration: produce actual relocated S7 streams, look up named edges in a source-
qualified physical search session and bind that cohort, partial geometry and FEA into one pinned pack.
Four separate city windows in the union do not form a verified intercity network."""
import argparse, hashlib, json, sqlite3, struct, sys, tempfile
from collections import Counter
from contextlib import closing
from pathlib import Path
from factory_029 import ro,pin,legacy,module,enc,need
from converge_029 import inspect_coarse
from relocate_s7_029 import execute
def pipeline(repo,lanes,geo,fields,search,typed,old_fea,new_fea,out):
    repo,lanes,geo,fields,search,typed,old_fea,new_fea,out=map(Path,(repo,lanes,geo,fields,search,typed,old_fea,new_fea,out))
    need(out.name.endswith('.NON_DRIVABLE') and not out.exists(),'fresh LAB workspace required');out.mkdir(parents=True)
    L=legacy(repo);pv,reg=L.provider_mod(repo);pm=json.loads((search/'EDITION.json').read_bytes());d=pm['domain'];layout=pm['layout']
    regn=d['profile'];g=pin(geo)
    need(g==d['geometry_sha256'],'foreign source')
    s7=execute(repo,geo,fields,search,typed,out/'search-relocation.NON_DRIVABLE')
    sys.path.insert(0,str(lanes/'resource'));typmod=module('o029_dated_typ',lanes/'resource/literal_typ029.py')
    typ=out/'TYP.NON_DRIVABLE.zip1';styp=typmod.build(repo,search,pin(search/'EDITION.json'),typ)
    sys.path.insert(0,str(lanes/'provider'));session=module('o029_dated_provider',lanes/'provider/dated_provider_029.py')
    pocket=out/'source-search.NON_DRIVABLE';pkey=session.admit(repo,search,fields,pin(search/'EDITION.json'),pocket)
    with reg.Bundle(repo,pocket,pkey) as sb,session.DatedCrossResourceSession(repo,pv.Provider(sb)) as sc:
        items=[]
        for i,(c,attr,x,y,dx,dy,n) in enumerate(struct.iter_unpack('<II4i36s',(search/'RD.NON_DRIVABLE.raw').read_bytes()[94:])):
            if c not in {q[0] for q in items}:items.append((c,d['owners'][c]['name:en'].upper(),n.strip(b'\0').decode(),i))
        hits=[]
        for idx,city,street,i in items:
            q=sc.find(city,street)
            need(q['match'] and q['match']['rd']==i and q['edges'],'confirmed city cannot open actual S7')
            hits.append({'cty_id':idx,'rd_key':i,'old_s7':len(q['edges'])})
    oldpins=json.loads((repo/'research/omega-native-open-blocker-001/omega_absolute_028/navigation'/('REGIONAL-FEA-'+('union' if regn=='multiregion-windows' else regn)+'.json')).read_bytes())
    need(oldpins['geometry_sha256']==g and pin(old_fea)==oldpins['fea_sha256'],'unrelated physical FEA')
    files={k:search/(k+'.NON_DRIVABLE.'+('raw' if k=='RD' else 'zip1')) for k in L.ROLES}
    loc=out/'search-relocation.NON_DRIVABLE';files.update({'TYP':typ,'FEA':new_fea,'TYPED.FIELDS':typed,'RELOCATED.S7':loc/'S7.spans','S7.DIRECTORY':loc/'DIRECTORY.json'})
    pack=out/'snapshot.NON_DRIVABLE';ep=reg.pack(repo,pack,regn,g,layout,{k:(p,p.stat().st_size,pin(p)) for k,p in files.items()})
    with reg.Bundle(repo,pack,ep) as b:
        p=pv.Provider(b);coarse=inspect_coarse(p,b,geo,oldpins['fea_sha256'],old_fea)
        # Forward query ends on actual packed named bytes, not a hidden OSM index.
        with p.open_member('RELOCATED.S7',s7['wire_sha256']) as f,p.open_member('S7.DIRECTORY',s7['directory_sha256']) as dr:
            qids={v['rd_key'] for v in hits};n=Counter()
            for panel,off,count in json.loads(dr.read()):
                need(f.tell()==off,'relocated physical scan gap')
                for slot,tag,rd in struct.iter_unpack('<HBI',f.read(7*count)):
                    if rd in qids:n[rd]+=1
            need(not f.read(1),'trailing S7 source')
        for hit in hits:hit['new_s7_including_copies']=n[hit['rd_key']]
        # Physical geometries which were not representable remain withheld; a search hit is not a stopping position.
    return dict(profile=regn,layout=layout,edition=ep,source_search_pin=pkey,verified_search_chains=hits,ordinary_full_roles=[*L.ROLES,'FEA'],supplemental_typ=styp,dated_mp0='PARTIAL_FIELDS_ONLY',relocation=s7,coarse=coarse,real_s8=0,route_permissions=0,native=0,release=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('repo','lanes','geo','fields','search','typed','old_fea','new_fea','out'):p.add_argument(k)
    print(enc(pipeline(**vars(p.parse_args()))).decode(),end='')
