"""Frozen OSM source-only graph. No native, driving or current access claim."""
import json,sys,xml.etree.ElementTree as ET
from pathlib import Path
from collections import Counter
from obligations import derive

ACCESS=('motorcar','motor_vehicle','vehicle','access')
def tags(e):return {t.get('k'):t.get('v') for t in e.findall('tag')}
def node_review(t):
    # Conservative quarantine, not a blanket legal denial. Do not infer passability
    # from way-level permission when a point barrier or node restriction exists.
    return any(k.split(':')[0] in ACCESS+('barrier','ford','maxweight','maxheight','maxwidth','maxlength','maxaxleload') for k in t)

def directions(t, experimental=False):
    if any(k.split(':')[0] in ACCESS+('oneway',) and ':' in k for k in t):
        return (), 'unsupported_qualified_access_or_direction'
    access=next((t[k] for k in ACCESS if k in t),None)
    if access not in ('yes','designated') and not (experimental and access is None):
        return (), 'explicitly_denied' if access in ('no','private') else 'unknown_or_unsupported_access'
    v=t.get('oneway')
    if v in ('yes','true','1'):return (1,),None
    if v in ('-1','reverse'):return (-1,),None
    if v in ('no','false','0'):return (1,-1),None
    return (), 'unknown_or_unsupported_direction'

def restrict(arcs, f, v, to, kind):
    ins=[a for a,(_,y) in arcs.items() if y==v and a[0]==f]
    outs=[a for a,(x,_) in arcs.items() if x==v]
    for a in ins:
        for b in outs:
            match=b[0]==to and (f!=to or b==(a[0],a[1],-a[2]))
            if match!=kind.startswith('only_'):
                yield a,b

def compile_graph(source, candidate, experimental=False):
    pin=derive(source,candidate)
    base=candidate/'Map.ATLAS_LAB_ONLY/core.LAB_ONLY'
    meta=json.loads((base/'SOURCE_REPORT.json').read_text())['source']
    doc=ET.fromstring(source.read_bytes())
    way={int(w.get('id')):([int(n.get('ref')) for n in w.findall('nd')],tags(w)) for w in doc.findall('way')}
    nodes={int(n.get("id")):node_review(tags(n)) for n in doc.findall("node")}
    arcs={}; access_status={}; blocked=[]; omitted=Counter()
    retained={w for w,*_ in meta['retained_way_segment_node_ids']}
    for w,i,*_ in meta['retained_way_segment_node_ids']:
        n,t=way[w]; ds,error=directions(t,experimental)
        if error:omitted[error]+=1;continue
        if any(nodes.get(x,True) for x in (n[i],n[i+1])):
            omitted["node_access_requires_review"]+=1
            continue
        for d in ds:
            arcs[w,i,d]=(n[i], n[i+1])[::d]
            access_status[w,i,d]='SOURCE_EXPLICIT' if any(k in t for k in ACCESS) else 'UNKNOWN_NOT_ADMITTED'
    prohib=set(); quarantine=set()
    for r in doc.findall('relation'):
        t=tags(r); members=[(m.get('type'), m.get('role'),int(m.get('ref'))) for m in r.findall('member')]
        if t.get('type','').split(':')[0]!='restriction' or not any(k=='way' and ref in retained for k,_,ref in members):continue
        kind=t.get('restriction','')
        role={s:[(k,x) for k,q,x in members if q==s] for s in ['from','via','to']}
        if (len(members)!=3 or any(len(v)!=1 for v in role.values()) or
            [role[s][0][0] for s in role]!=['way','node','way'] or
            set(t)-{'type','restriction','source','note','fixme','created_by'} or
            kind not in {'no_left_turn','no_right_turn','no_straight_on','no_u_turn','only_left_turn','only_right_turn','only_straight_on'}):
            blocked.append((int(r.get('id')), 'unsupported_relation'))
            quarantine.update(ref for k,_,ref in members if k=='way')
            continue
        f,v,to=(role[s][0][1] for s in role)
        if f not in way or to not in way or v not in way[f][0] or v not in way[to][0] or (f==to and kind!='no_u_turn'):
            blocked.append((int(r.get('id')), 'unresolved_relation'))
            quarantine.update((f,to))
            continue
        prohib.update(restrict(arcs,f,v,to,kind))
    excluded_by_relation=sum(k[0] in quarantine for k in arcs)
    arcs={k:v for k,v in arcs.items() if k[0] not in quarantine}
    prohib={(a,b) for a,b in prohib if a in arcs and b in arcs}
    return dict(pin=pin, excluded=dict(omitted), mode='EXPERIMENTAL_DIRECTION_ONLY' if experimental else 'STRICT', arcs=[[list(k),list(v),access_status[k]] for k,v in sorted(arcs.items())],
      forbidden=[[a,b] for a,b in sorted(prohib)], blocked_relations=sorted(blocked), quarantined_arcs=excluded_by_relation, admission='NO_GO')

if __name__=='__main__':
    print(json.dumps(compile_graph(*map(Path,sys.argv[1:3]),experimental=sys.argv[3:]==['--direction-only']),sort_keys=True,indent=2))
