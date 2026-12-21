"""Compare authored prefix machine with direct, independent suffix matching on bound source legs and alternatives."""
from collections import Counter,defaultdict
from pathlib import Path
import argparse, hashlib, json
from multiscale_029 import setup,pin,need
def go(repo,profile,ledger,store):
    r=setup(repo)/'omega_absolute_026/completion/navigation'
    need(profile in ('H26','UNION'),'bad profile')
    spec=json.loads((r/(profile+'-JOINT-RULES-026.json')).read_bytes())
    need(pin(ledger)==spec['ledger_sha256'],'unknown source ledger')
    def obj(k):
        p=Path(store)/spec[k];need(pin(p)==p.name,'corrupt stored semantic component');return json.loads(p.read_bytes())
    topo,m=obj('topology_sha256'),obj('machine_sha256');need(not m['coverage'],'scope must remain partial')
    lookup=defaultdict(lambda:[set(),set()]);rules=[];maxlen=0
    for line in Path(ledger).open():
        row=json.loads(line);seq=tuple(row['ordered_edges'] or ());tags=row['source_tags']
        if not seq:continue
        vals={v for k,v in tags.items() if k=='restriction' or k in ('restriction:motor_vehicle','restriction:motorcar')}
        need(len(vals)==1,'ambiguous bound restriction kind');v=vals.pop();need(v.startswith(('only_','no_')),'unknown bound mode')
        for i in range(1,len(seq)):
            if v.startswith('only_'):lookup[seq[:i]][0].add(seq[i])
            elif i==len(seq)-1:lookup[seq[:i]][1].add(seq[i])
        rules.append((seq,row['source_binding']));maxlen=max(maxlen,len(seq)-1)
    successors=defaultdict(list)
    for k,(s,t) in topo.items():successors[s].append(k)
    checked=Counter();kinds=Counter();hasher=hashlib.sha256();nod=m['nodes']
    def check(tokens,group):
        n=0;hist=[];blocked=False
        for k in tokens:
            req=set();ban=set()
            for length in range(1,min(len(hist),maxlen)+1):
                found=lookup.get(tuple(hist[-length:]))
                if found:req.update(found[0]);ban.update(found[1])
            need((sorted(req),sorted(ban))==(nod[n][2],nod[n][3]),'independent overlapping restriction disagreement')
            # Ambiguous or incomplete never becomes a permission; nominal connectivity is checked separately.
            need(not hist or topo[hist[-1]][1]==topo[k][0],'disconnected sequence')
            blocked|=(m['states'][k]=='DENY') or (len(req)<=1 and not req&ban and bool((req and k not in req) or k in ban))
            while n and k not in nod[n][0]:n=nod[n][1]
            n=nod[n][0].get(k,0);hist.append(k)
        status='BLOCKED' if blocked else 'HELD'
        checked[group+'/'+status]+=1;hasher.update((json.dumps([tokens,group,status],separators=(',',':'))+'\n').encode())
    for seq,binding in rules:
        kinds[binding]+=1;check(seq,'source_rule')
        for i in range(1,len(seq)):
            for alternative in sorted(successors[topo[seq[i-1]][1]]):
                if alternative!=seq[i]:check(seq[:i]+(alternative,),'alternative_at_prefix')
        if len(seq)>2:
            for off in range(1,len(seq)-1):check(seq[off:],'omitted_prefix')
    return dict(profile=profile,bound_rules=len(rules),source_binding_types=kinds,compared_sequences=checked,comparisons_sha256=hasher.hexdigest(),max_required_history=maxlen,source_ledger_sha256=pin(ledger),comparison='direct suffix-set semantics over exact published ordered source legs vs qualified O26 prefix automaton. Alternatives in audited member subgraph only. No individual route exported.',coverage_complete=False,permissions=0,route_calculation=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('repo','profile','ledger','store'):p.add_argument(k)
    print(json.dumps(go(**vars(p.parse_args())),sort_keys=True,indent=2))
