"""Build real detached S0/S5 field panels, recover typed joins across panels for a source restriction."""
import argparse,hashlib,json,os,re,sqlite3,sys,tempfile
from pathlib import Path
from contextlib import closing
def run(base,geom,rids):
    base=Path(base).resolve();g=Path(geom).resolve();b=base/'research/omega-native-open-blocker-001';os.environ['OMEGA026_BASE']=str(base)
    sys.path[:0]=[str(b/'omega_absolute_026/geometry'),str(b/'omega_absolute_025/navigation')]
    import native_fields_026 as wire
    from source_policy import compile_from_db
    rows=[]
    with closing(sqlite3.connect(g.as_uri()+'?mode=ro',uri=True)) as db,tempfile.TemporaryDirectory() as work:
        db.execute('begin')
        cache={}
        for rid in rids:
            policy=compile_from_db(db,rid);result={'id':rid,'source_disposition':policy['binding']['disposition'],'panels':{},'matched_legs':0,'typed_joins':0,'withheld_joint_s4':0}
            if not policy['rules']:raise ValueError('not bound to source')
            rule,=policy['rules'];last=None;result['mode']=rule['mode']
            for token in rule['ordered_edges']:
                k=token[:-1];w=int(re.fullmatch(r'w(\d+):n\d+>n\d+#\d+',k)[1])
                if w not in cache:
                    path=Path(work)/(str(w)+'.NON_DRIVABLE')
                    receipt=wire.build(g,path,w);m=json.loads((path/'BUILD.json').read_bytes());d=wire.read_fields(path);cache[w]=(receipt,m,d)
                receipt,m,d=cache[w];result['panels'][str(w)]=receipt['artifacts']['S5.fields']['sha256']
                e,=[e for e in m['edges'] if e['key']==k]
                a,z,metric=d['edges'][e['slot']]
                if token[-1]=='-':a,z=z,a
                start=(m['node_ids'][a],tuple(d['points'][a]));end=(m['node_ids'][z],tuple(d['points'][z]))
                # Check against independent original directional endpoints and quantized E7 in O25 geometry.
                x=db.execute('select a,b,ax,ay,bx,by from segments where key=?',(k,)).fetchone()
                expected=((x[0],tuple(round(v/100) for v in x[2:4])),(x[1],tuple(round(v/100) for v in x[4:])))
                if token[-1]=='-':expected=expected[::-1]
                if (start,end)!=expected:raise ValueError('oriented S5 endpoints differ')
                if last:
                    prev_end,prev_way,prev_withheld=last
                    if prev_end!=start:raise ValueError('mismatched source ID or locally decoded S0')
                    result['typed_joins']+=1
                    if prev_way!=w:
                        if not prev_withheld or str(a) not in m['withheld_s4']:raise ValueError('outside incidence spuriously advertised as a complete junction')
                        result['withheld_joint_s4']+=1
                result['matched_legs']+=1;last=(end,w,str(z) in m['withheld_s4'])
            rows.append(result)
    return dict(scope='Typed source-turn arms match newly reread genuine detached S5/S0 field ranges in separate author panels. Cross-panel junction S4, native rule encoding, OEM route and passability NOT established.',relations=rows,road_permissions=0,native_restrictions=0,oem_route=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('base');p.add_argument('geometry');p.add_argument('relation',nargs='+',type=int);a=p.parse_args()
    print(json.dumps(run(a.base,a.geometry,a.relation),sort_keys=True,indent=2))
