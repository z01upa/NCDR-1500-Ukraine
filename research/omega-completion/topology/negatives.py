"""Independent source ID audit against equal-XY swaps that pass S4/S5 syntax.
Usage: as candidate.py, prepend path to candidate.py as argument one.
"""
import sys,runpy,json,struct
from pathlib import Path
from collections import Counter
if not __debug__:raise RuntimeError('mandatory checks')
sys.argv=sys.argv[1:]
ctx=runpy.run_path(sys.argv[0])
read=ctx['read'];out=ctx['out'];new=ctx['new'];own=ctx['own']
owner={key:n for n,key in new.items()}
expect={}
for _,_,_,u,v,*_,replicas in ctx['rows']+ctx['additions']:
    for p,j,forward,_ in replicas:
        for side,n in enumerate((u,v) if forward else (v,u)):
            expect[p,j,side]=n
def check_local(g,p):
    for j,e in enumerate(g['edges']):
        for side,(f,s) in enumerate(e['ends']):
            if not f and owner[p,s]!=expect[p,j,side]:
                raise ValueError('source ID')
swaps=stale=0
for pt,keys in ctx['xyindex'].items():
    if len(keys)<2:continue
    (p,a),(q,b)=keys[:2]
    assert p==q and a!=b
    g=out[p];check_local(g,p)
    raw=bytearray(ctx['inflate'](ctx['vz'][p],ctx['vc'][p][5]))
    start=g['index'][4][0]
    l=start+10*a;r=start+10*b
    raw[l:l+10],raw[r:r+10]=raw[r:r+10],raw[l:l+10]
    for j,e in enumerate(g['edges']):
        for side,(f,s) in enumerate(e['ends']):
            if not f and s in (a,b):
                struct.pack_into('<H',raw,g['index'][5][0]+14*j+6+side*2,a+b-s)
    bad=read(raw)
    assert bad['coordinates']==g['coordinates']
    try:check_local(bad,p)
    except ValueError:swaps+=1
    else:raise AssertionError('identity change escaped')
for p,g in enumerate(out):
    for j,e in enumerate(g['edges']):
        for side,(f,s) in enumerate(e['ends']):
            if not f:continue
            n=expect[p,j,side]
            if own[n]==new[n]:continue
            assert owner[own[n]]!=n
            if ctx['xyindex'][g['secondary'][s]]==[own[n]]:
                raise AssertionError('stale owner accepted')
            stale+=1
assert swaps and stale==ctx['shifted']
result=dict(candidate=ctx['sha'](ctx['data']),release='NO_GO',equal_xy_identity_swaps_syntactically_valid_but_rejected=swaps,stale_foreign_heads_rejected=stale)
print(result);Path('NEGATIVE.json').write_text(json.dumps(result,indent=2)+'\n')
