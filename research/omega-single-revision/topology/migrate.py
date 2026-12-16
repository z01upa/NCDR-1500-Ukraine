"""Rebuild an isolated MP0 and bind source edge occurrences to decoded bytes.
Run with same arguments as candidate.py, prepended by path to candidate.py.
Outputs a private ledger and public aggregate only; not an OEM address/S8 map.
"""
import sys,runpy,json
from pathlib import Path
from collections import Counter
from xml.etree.ElementTree import iterparse
import io
sys.argv=sys.argv[1:]
ctx=runpy.run_path(sys.argv[0])
sha=ctx['sha']
candidate=sha(ctx['data'])
assert candidate=='947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2'
sourced_rows=ctx['rows']+ctx['additions']
ords={(p,j):(w,i,((u,v) if fw else (v,u))) for w,i,_,u,v,*_,reps in sourced_rows for p,j,fw,loc in reps}
assert len(ords)==ctx['result']['checked_physical_edges']
inv={k:n for n,k in ctx['new'].items()}
physical={}
for p,g in enumerate(ctx['out']):
    for j,e in enumerate(g['edges']):
        nodes=[]; local=[]
        for f,k in e['ends']:
            if f:
                [key]=ctx['xyindex'][g['secondary'][k]]
                assert key[0]!=p
            else:
                key=(p,k)
                local.append(inv[key])
            nodes.append(inv[key])
        w,i,expected=ords[p,j]
        assert tuple(nodes)==expected
        physical.setdefault((w,i),[]).append((p,j,tuple(nodes),local,e['length_word']))
added_ways={r[0] for r in ctx['additions']}; names={}
for _,x in iterparse(io.BytesIO(ctx['pin'])):
    if x.tag=='way' and (n:=int(x.attrib['id'])) in added_ways:
        names[n]=next((tag.attrib['v'] for tag in x.findall('tag') if tag.attrib['k']=='name'),None)
    if x.tag in ('node','way','relation'):x.clear()
assert set(names)==added_ways
rows=[]
for w,i,name,u,v,_,_,mm,word,_ in sourced_rows:
    r=physical[w,i]
    assert all(wd==word and set(ns)=={u,v} for p,j,ns,loc,wd in r)
    r=[[p,j,ns==(u,v),loc] for p,j,ns,loc,wd in r]
    assert {p for p,*_ in r}=={ctx['new'][u][0],ctx['new'][v][0]}
    rows.append([w,i,name if (w,i) not in ctx['G']['add'] else names[w],u,v,ctx['new'][u],ctx['new'][v],mm,word,r])
rows.sort(key=lambda x:tuple(x[:2]))
assert len(rows)==len({tuple(r[:2]) for r in rows})==109611
source=sha(ctx['pin'])
stable=lambda o:json.dumps(o,separators=(',',':')).encode()
binding=dict(binding_sha256=sha(stable([candidate,source,rows])),
    nodes=len(inv),occurrences=len(rows),reciprocal_pairs=sum(len(r[-1])==2 for r in rows),
    physical_words_checked=len(ords),named_occurrences=sum(bool(r[2]) for r in rows),
    distinct_raw_labels=len({r[2] for r in rows if r[2]}),logical_millimetres=sum(r[7] for r in rows),
    scope='detached S5/source-ID ledger; not S8, not stock',matched_additions=len(ctx['additions']))
public=dict(schema='omega migrated physical binding v1',candidate_sha256=candidate,source_sha256=source,release='NO_GO',physical_binding=binding)
priv=dict(public,physical_binding=dict(binding,private_occurrence_rows=rows))
tmp=Path('migrated-ledger.private.tmp');tmp.write_bytes(stable(priv));tmp.replace('migrated-ledger.private.json')
Path('MIGRATION.json').write_text(json.dumps(public,indent=2)+'\n')
print(json.dumps(public,indent=2))
