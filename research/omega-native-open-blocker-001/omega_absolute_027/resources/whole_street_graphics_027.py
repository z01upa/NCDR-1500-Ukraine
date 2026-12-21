"""Independently join a full street-only name domain to actual physical S0, S5 and type-20 bytes."""
import argparse,contextlib,json,struct,sys
from pathlib import Path
from civic_s7_027 import imports,need,pin,js,sha,ro,P
from street_domains_027 import check
def run(repo,civic,mp0,mpin,wide,wpin,graphic,gpin):
    receipt=check(repo,civic,mp0,wide,mpin,wpin)
    c,f=imports(repo);readxy=f.support('reader').s0
    s0=(mp0/'S0.body').read_bytes();s5=(mp0/'S5.body').read_bytes();s7=(wide/'S7.fragment').read_bytes();projected={}
    with contextlib.closing(ro(mp0/'slots.sqlite')) as db:
        for panel,off,n in json.loads((wide/'s7-spans.json').read_bytes()):
            o,v,u,size=db.execute('select s0off,s0size,s5off,s5size from panels where panel=?',(panel,)).fetchone()
            npts=db.execute('select count(*) from s0 where panel=?',(panel,)).fetchone()[0]
            xy,_=readxy(s0[o:o+v],npts);key=dict(db.execute('select slot,key from s5 where panel=?',(panel,)))
            for slot,mode,rd in struct.iter_unpack('<HBI',s7[off:off+7*n]):
                need(8*(slot+1)<=size and mode==0,'bad street slot')
                a,b,L=struct.unpack_from('<HHI',s5,u+8*slot)
                need(L==f.length(xy[a],xy[b]) and key[slot] not in projected,'bad length or duplicate physical key')
                projected[key[slot]]=(rd,*xy[a],*xy[b])
    gp=graphic/'manifest.json';need(pin(gp)==gpin,'wrong graphic pin');g=json.loads(gp.read_bytes())
    need(g['geometry_sha256']==json.loads((wide/'STREET-EDITION.json').read_bytes())['geometry_sha256'],'different geometry')
    for name,h in g['files'].items():need(pin(graphic/name)==h,'changed graphics evidence')
    sys.path.insert(0,str(repo/P/'omega_absolute_026/navigation'));from read_strokes import cells,content
    hits=set();owners=set()
    for (c,i,coords),(c2,i2,k) in zip(cells(graphic/'TYPE20.NON_DRIVABLE.labparts',g),content(graphic/'bindings.jsonl'),strict=True):
        need((c,i)==(c2,i2),'bad FEA lookup binding')
        if k in projected:
            need(projected[k][1:]==coords and k not in hits,'directed physical coordinates disagree')
            hits.add(k);owners.add(c)
    held={k for k,_ in content(graphic/'holds.jsonl')}
    need((projected.keys()-hits)<=held,'graphic keys unaccounted')
    return {**receipt,'actual_s7_s5_s0_to_type20':len(hits),'graphic_cells':len(owners),'explicit_graphic_holds':len(projected)-len(hits),'logical_key_rd_e5_sha256':sha((js(sorted(projected.items()))+'\n').encode()),'graphic_manifest_sha256':gpin,'atlas':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('repo','civic','mp0','mpin','wide','wpin','graphics','gpin'):p.add_argument(n,type=Path if n in ('repo','civic','mp0','wide','graphics') else str)
    a=p.parse_args();print(js(run(a.repo,a.civic,a.mp0,a.mpin,a.wide,a.wpin,a.graphics,a.gpin)))
