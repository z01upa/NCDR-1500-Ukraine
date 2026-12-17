"""Join via-node restrictions to ordered S5 slot pairs; never activate a rule."""
from collections import Counter, defaultdict
from pathlib import Path
from xml.etree.ElementTree import iterparse
import hashlib, json, sys
import binding

def index(rows):
    out=defaultdict(list); owners={}; inverse={}
    for w,i,_,u,v,a,b,mm,word,copies in rows:
        for node,key in ((u,tuple(a)),(v,tuple(b))):
            binding.need(owners.setdefault(node,key)==key and inverse.setdefault(key,node)==node)
            local=[(p,j,fw) for p,j,fw,loc in copies if p==key[0] and node in loc]
            binding.need(len(local)==1)
            p,j,fw=local[0]
            out[w,node].append((key,j,i,node==v,fw))
    return out

def link(members, tags, slots, ways):
    if sorted((r,t) for r,t,_ in members)!=[('from','way'),('to','way'),('via','node')]:
        return 'complex',None
    roles={r:x for r,t,x in members}
    n=roles['via']; result=[]
    if roles['from']==roles['to']:return 'same_way',None
    for role in ('from','to'):
        w=roles[role]
        nodes=ways.get(w,([],{}))[0]
        if not nodes or n not in nodes:return 'missing_source',None
        if nodes.count(n)!=1 or n not in (nodes[0],nodes[-1]):return 'ambiguous_source',None
        if len(slots[w,n])!=1:return 'missing_or_multiple_slots',None
        key,j,i,ends,fw=slots[w,n][0]
        binding.need(i==(len(nodes)-2 if ends else 0))
        forward=(role=='from')==ends
        result.append((key,j,forward==fw))
    binding.need(result[0][0]==result[1][0] and result[0][1]!=result[1][1])
    qualified=any(k=='except' or k.startswith('restriction:') or 'conditional' in k for k in tags)
    return ('qualified' if qualified or not tags.get('restriction') else 'bound'),result

def check(xml,ledger,mp0):
    baseline=binding.check(xml,ledger,mp0)
    slots=index(json.loads(ledger.read_bytes())['physical_binding']['private_occurrence_rows'])
    ways={};relations=[]
    for _,x in iterparse(xml):
        if x.tag in ('way','relation'):
            tags={k.get('k'):k.get('v') for k in x.findall('tag')}
            if x.tag=='way':
                ways[int(x.get('id'))]=([int(n.get('ref')) for n in x.findall('nd')],tags)
            elif tags.get('type','').split(':')[0]=='restriction':
                relations.append((int(x.get('id')),[(m.get('role'),m.get('type'),int(m.get('ref'))) for m in x.findall('member')],tags))
        if x.tag in ('node','way','relation'):x.clear()
    counts=Counter();pairs={}; records=[]
    for rid,m,t in sorted(relations):
        status,pair=link(m,t,slots,ways)
        counts[status]+=1
        if pair:
            pairs.setdefault(tuple(pair),[]).append(rid)
        records.append([rid,status,pair,t])
    return dict(candidate=baseline['candidate'],source=baseline['source'],ledger=baseline['ledger'],
                status='NO_GO',scope='Source endpoint identity and oriented local S5 slot pairs only; no permissions or stock maneuvers inferred.',
                relations=len(records),counts=counts,distinct_ordered_pairs=len(pairs),multiple_relations_per_pair=sum(len(v)>1 for v in pairs.values()),
                records_sha256=hashlib.sha256(json.dumps(records,sort_keys=True,separators=(',',':')).encode()).hexdigest())
if __name__=='__main__':print(json.dumps(check(*map(Path,sys.argv[1:])),indent=2,sort_keys=True))
