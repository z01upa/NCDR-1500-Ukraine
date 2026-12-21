"""Independent oracle: contract all noncollapsed typed source edges. Then remove each
quantized-equal source edge in turn on that small quotient, retaining multiplicity.
Reports aggregates only: no locations, driving instructions or permissions."""
import argparse,hashlib,json
from collections import Counter,defaultdict
from contextlib import closing
from factory_029 import ro,pin,need,enc
class DS:
    def __init__(self):self.parent={};self.sz={}
    def root(self,x):
        if x not in self.parent:self.parent[x]=x;self.sz[x]=1
        while self.parent[x]!=x:
            self.parent[x]=self.parent[self.parent[x]];x=self.parent[x]
        return x
    def merge(self,a,b):
        a,b=self.root(a),self.root(b)
        if a==b:return
        if self.sz[a]<self.sz[b]:a,b=b,a
        self.parent[b]=a;self.sz[a]+=self.sz[b];del self.sz[b]
def examine(geo,field):
    q=DS();edges={}
    with closing(ro(geo)) as d:
        for k,a,b,x,y,u,v in d.execute('select key,a,b,ax,ay,bx,by from segments'):
            if tuple(round(i/100) for i in (x,y))!=tuple(round(i/100) for i in (u,v)):q.merge(a,b)
            else:
                q.root(a);q.root(b);edges[k]=(a,b,(x,y)==(u,v))
    adj=defaultdict(list)
    for k,(a,b,_) in edges.items():
        x,y=q.root(a),q.root(b);adj[x].append((k,y));adj[y].append((k,x))
    def connected(a,b,ignore):
        if a==b:return True
        visited={a};st=[a]
        while st:
            for k,v in adj[st.pop()]:
                if k==ignore or v in visited:continue
                if v==b:return True
                visited.add(v);st.append(v)
        return False
    bridges={k for k,(a,b,_) in edges.items() if not connected(q.root(a),q.root(b),k)}
    raw=len(q.sz)
    for a,b,_ in edges.values():q.merge(a,b)
    out=dict(geometry_sha256=pin(geo),full_logical_components=len(q.sz),all_collapsed_withheld_components=raw,collapsed=len(edges),collapsed_equal_e7=sum(a[2] for a in edges.values()),single_edge_bridges=len(bridges),nonbridges=len(edges)-len(bridges),group_effect_exceeds_individual_cut_count=raw-len(q.sz)>len(bridges),method='uncontracted typed IDs, noncollapsed DSU, edge-deletion BFS on quotient multigraph',native_transitions=0,road_permissions=0)
    if field:
        with closing(ro(field)) as f:
            meta=dict(f.execute('select * from meta'))
            need(meta['geometry']==pin(geo),'foreign physical profile')
            actually={k for k, in f.execute("select key from holds where reason='COLLAPSED_E5_KEEP_LOGICAL'")}
            need(set(edges)==actually,'hold ledger disagrees')
            # Scan once; a held key must not have an emitted S5 slot.
            held_emitted=sum(1 for k, in f.execute('select key from slots') if k in actually)
            need(held_emitted==0,'a held logical edge became a physical right-of-way')
            out.update(checked_field_sha256=pin(field),all_collapsed_found_in_logical_source_and_private_hold_ledger=True,emitted_collapsed_spans=held_emitted,all_individual_bridges_held=True)
    return out
def historical(db):
    with closing(ro(db)) as s:
        both=s.execute("""WITH local AS (
        SELECT a id,panel,ia ix,count(*) n FROM s5 WHERE NOT fa GROUP BY a,panel,ia
        UNION ALL SELECT b id,panel,ib ix,count(*) n FROM s5 WHERE NOT fb GROUP BY b,panel,ib
        ),degree AS (SELECT id,panel,ix,sum(n) n FROM local GROUP BY id,panel,ix),
        pair AS (SELECT way,seq FROM s5 GROUP BY way,seq HAVING count(*)=2)
        SELECT sum(support=2),sum(support<2) FROM (
        SELECT e.way,e.seq,sum(coalesce(d.n,1)>1) support FROM pair p join s5 e using(way,seq)
        LEFT JOIN degree d ON d.panel=e.panel AND d.id=(CASE e.fa WHEN 0 THEN e.a ELSE e.b END)
        AND d.ix=(CASE e.fa WHEN 0 THEN e.ia ELSE e.ib END) GROUP BY e.way,e.seq)""").fetchone()
        return {'typed_witnesses_both_ends':both[0],'held_absent_extra_incidence':both[1],'reciprocal_pairs':sum(both),'locator':pin(db),'native_interparcel_transitions':0}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='c',required=True)
    a=s.add_parser('source');a.add_argument('geometry');a.add_argument('--fields')
    a=s.add_parser('historical');a.add_argument('database')
    a=p.parse_args();print(enc(examine(a.geometry,a.fields) if a.c=='source' else historical(a.database)).decode(),end='')
