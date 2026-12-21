"""Use O26 source automaton on supplied traces named by pinned O27 panel/slot; never route real traffic."""
import argparse,collections,hashlib,json,sqlite3,sys
from contextlib import ExitStack,closing
from pathlib import Path
from view_027 import digest,require
def ro(p):return sqlite3.connect(Path(p).resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
class Trace:
    def __init__(self,base,store,expect,fields,lookup,join_receipt):
        hist=Path(base)/'research/omega-native-open-blocker-001/omega_absolute_026/completion/navigation';sys.path.insert(0,str(hist));from validate_stored_026 import open_component
        from semantic_machine_026 import evaluate
        self.eval=evaluate;self.top=open_component(store,expect['topology_sha256']);self.machine=open_component(store,expect['machine_sha256'])
        fd=Path(fields);self.fp=digest(fd/'BUILD.json');m=json.loads((fd/'BUILD.json').read_bytes());self.layout=m['layout']
        require(expect['geometry_sha256']==m['logical_geometry_sha256'] and expect['source_sha256']==m['source_sha256'] and self.layout in ('a','b'),'mixed source/edition')
        require(digest(lookup)==join_receipt['private_lookup_sha256'] and self.fp==join_receipt['fields'][self.layout]['build_sha256'],'mixed physical join')
        require(m['artifacts']['slots.sqlite']['sha256']==digest(fd/'slots.sqlite'),'changed slots')
        self.db=ro(fd/'slots.sqlite');self.lu=ro(lookup)
    def close(self):self.db.close();self.lu.close()
    def check(self,edition,legs):
        require(edition==self.fp and legs,'empty trace or mixed edition')
        requests=[];prev=None;cross=0
        for p,i,sign,fr,to in legs:
            require(sign in ('+','-') and type(p)==type(i)==int and type(fr)==type(to)==int and 0<=fr<to<=1000000,'bad physical segment control')
            r=self.db.execute('select key,a,b from s5 where panel=? and slot=?',(p,i)).fetchone()
            if not r:return 'HELD_MISSING_PHYSICAL_SLOT',cross
            key,a,b=r
            proof=self.lu.execute(f'select p{self.layout},s{self.layout} from strokes where key=?',(key,)).fetchone()
            require(proof==(p,i),'not a physical/FEA correlated key')
            k=key+sign;typed=['n'+str(a),'n'+str(b)];typed=typed if sign=='+' else typed[::-1]
            if self.top.get(k)!=typed:return 'HELD_NO_DIRECTED_SOURCE_BINDING',cross
            if prev is not None:
                if prev[1]!=typed[0]:return 'HELD_NO_TYPED_JOIN',cross
                cross+=prev[0]!=p
            prev=p,typed[-1]
            requests.append(dict(edge=k,start=fr,end=to))
        got=self.eval(self.top,self.machine,dict(schema='omega025/sequence/1',complete_history=True,legs=requests))
        require(not got['native_route'] and got['road_permissions']==0 and got['status'] in ('BLOCKED','HELD'),'unjustified real acceptance')
        return got['status'],cross
def audit(base,store,receipt,ledger,A,B,lookup,join):
    ex=json.loads(Path(receipt).read_bytes());require(digest(ledger)==ex['ledger_sha256'],'unapproved source rules')
    j=json.loads(Path(join).read_bytes())
    rows=collections.Counter();states=collections.Counter();crosses=collections.Counter();held=collections.Counter();sig=hashlib.sha256()
    with ExitStack() as ctx:
        traces=[ctx.enter_context(closing(Trace(base,store,ex,fd,lookup,j))) for fd in (A,B)]
        for t in traces:
            require(t.check(t.fp,[(-1,0,'+',0,1)])[0]=='HELD_MISSING_PHYSICAL_SLOT','unproved slot accepted')
            try:t.check('0'*64,[(0,0,'+',0,1)])
            except ValueError:pass
            else:raise ValueError('edition mismatch not refused')
        with Path(ledger).open() as f:
            for line in f:
                d=json.loads(line);seq=d['ordered_edges'];mode=d['source_binding']
                if not seq:continue
                result=[]
                for t in traces:
                    legs=[];missing=False
                    for it,e in enumerate(seq):
                        # Full segment/control is inherited; varied initial/final partial intervals test new physical interface.
                        slot=t.db.execute('select panel,slot from s5 where key=?',(e[:-1],)).fetchone()
                        if not slot:missing=True;break
                        legs.append((*slot,e[-1],250000 if it==0 else 0,750000 if it==len(seq)-1 else 1000000))
                    if missing:result.append('HELD_MISSING_GEOMETRY');continue
                    status,cross=t.check(t.fp,legs);result.append(status);crosses[t.layout+'_seams']+=cross;crosses[t.layout+'_relations_across_panels']+=int(cross>0)
                require(result[0]==result[1],'semantics changed on moving physical slots')
                rows[mode]+=1;states[result[0]]+=1
                sig.update((json.dumps([d['source_relation'],mode,result[0]],separators=(',',':'))+'\n').encode())
    require(sum(rows.values())==ex['bound'],'not all formally bound rules accounted')
    return dict(schema='o27/physical-rule-audit/1',profile=ex['profile'],source_rules=dict(rows),source_held_unchanged=ex['unbound'],physical_partial_trace_results=dict(states),typed_cross_panel_controls=dict(crosses),pair_outcome_sha256=sig.hexdigest(),source_automaton_sha256=ex['machine_sha256'],foreign_edition_refused=True,missing_slot_held=True,native_rules=0,permissions_added=0,scope='Source-only rules across physical slots; a shared XY is never a typed join. Cross-panel reference is not a native seam. No real route.')
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in ('base','store','receipt','ledger','A','B','lookup','join'):p.add_argument(n)
    a=p.parse_args();print(json.dumps(audit(**vars(a)),indent=2,sort_keys=True))
