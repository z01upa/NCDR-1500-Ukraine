"""Fail-closed S4 study: predict one-arm candidate masks for comparison; NEVER emit them as dated native fields."""
import argparse, collections, hashlib, itertools, json, os, sqlite3, struct, tempfile
from pathlib import Path
def need(condition,msg):
    if not condition: raise ValueError(msg)
def hashfile(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def ro(p):return sqlite3.connect(Path(p).resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
def candidate_masks(side,slot):
    need(side in (0,1) and 0<=slot<65536,'bad physical arm')
    # <offset,mask,value>, relative to head start; no tail/filler bytes.
    return [[0,31,1|(side<<4)],[2,255,slot&255],[3,255,slot>>8]]
def compile_observed_one_arm(raw_head,source_s5_incidence):
    """Limited readback of an EXISTING observed compact one-arm head. No transplant to a new edition."""
    need(isinstance(raw_head,(bytes,bytearray)) and len(raw_head)==10 and raw_head[0]&15==1,'HELD: independent one-arm head not observed')
    need(len(source_s5_incidence)==1,'HELD: no unique local S5 incidence')
    slot,side=source_s5_incidence[0]; fields=candidate_masks(side,slot)
    need(all((raw_head[pos]&mask)==value for pos,mask,value in fields),'HELD: physical side/slot conflict')
    return fields
def authorize_dated_emission(candidate):
    raise ValueError('HELD: authoring context cannot be inferred from local or profile incidence; no qualified dated S4 head')
def prepare(g,t,geo):
    meta=dict(t.execute('select * from meta'))
    need(meta.get('schema')=='029/typed-mp0-spans/1' and meta.get('scope')=='PARTIAL_NOT_MP0_NON_DRIVABLE' and meta.get('layout') in ('a','b') and meta.get('geometry')==hashfile(geo),'unqualified regional projection')
    if 'staged_parcel_limit' in meta:
        limit=meta['staged_parcel_limit'];need(limit.isdigit() and 0<int(limit)<=2048 and str(int(limit))==limit,'invalid staged restriction')
    # Membership in a stage limits output, not source degree; source degree always computed on the entire source graph.
    return meta
def single(g):
    # Count all source ends before physical filtering, including both ends of loops and collapsed/held edges.
    return {n for n, in g.execute('select n from (select a n from segments union all select b n from segments) group by n having count(*)=1')}
def proof(g,t,pin,ones):
    for p,n0,n2,span,flags in t.execute('select parcel,n0,n2,span5,typebits from pages order by parcel'):
        ns=[dict(t.execute('select slot,node from nodes where parcel=? and foreign_bit=?',(p,j))) for j in (0,1)]
        need([len(x) for x in ns]==[n0,n2] and len(span)==4*len(flags) and len(span)%8==0,'physical count')
        rows=list(t.execute('select slot,key from slots where parcel=? order by slot',(p,)))
        need(len(rows)*8==len(span),'S5 span count')
        for j,((slot,k),(u,v,_),(f,)) in enumerate(zip(rows,struct.iter_unpack('<HHI',span),struct.iter_unpack('<H',flags))):
            need(j==slot and not f&~0x3000,'wrong slot or locality')
            src=g.execute('select a,b from segments where key=?',(k,)).fetchone()
            need(src is not None,'source key absent')
            for s,knot in enumerate((u,v)):
                foreign=(f>>(12+s))&1
                node=ns[foreign][knot];need(node==src[s],'typed mismatch')
                if foreign or node not in ones:continue
                yield dict(classification="HELD_LOCAL_INCIDENCE_ONLY",physical_emission_authorized=False,edition=pin,parcel=p,local_s0_slot=knot,typed_node=node,edge=k,side=s,physical_s5_slot=slot,head_relative_candidate_masks=candidate_masks(s,slot))
def reread(g,t,pin,rows,ones):
    logical=[];n=0; seen=set()
    for v in rows:
        p,head,k,s=v['parcel'],v['local_s0_slot'],v['edge'],v['side'];typed=v['typed_node']
        need(v.get('classification')=='HELD_LOCAL_INCIDENCE_ONLY' and v.get('physical_emission_authorized') is False,'unjustified generation promotion');mm={ofs:(mask,val) for ofs,mask,val in v['head_relative_candidate_masks']};need(v['edition']==pin and typed in ones and typed not in seen,'wrong edition/source degree or duplicate owner')
        need(s in (0,1) and list(mm)==[0,2,3] and len(v['head_relative_candidate_masks'])==3 and [mm[i][0] for i in mm]==[31,255,255] and mm[0][1]==1+16*s,'invalid sparse row projection')
        slot=mm[2][1]+256*mm[3][1];need(slot==v['physical_s5_slot'] and 0<=mm[2][1]<256 and 0<=mm[3][1]<256,'incorrect index bytes')
        b,fs=t.execute('select substr(span5,?,8),substr(typebits,?,2) from pages where parcel=?',(8*slot+1,2*slot+1,p)).fetchone()
        nd=int.from_bytes(b[s*2:s*2+2],'little');f=int.from_bytes(fs,'little')
        need(nd==head and not f&(4096<<s) and t.execute('select node from nodes where parcel=? and foreign_bit=0 and slot=?',(p,head)).fetchone()==(typed,),'bad head identity')
        need(t.execute('select key from slots where parcel=? and slot=?',(p,slot)).fetchone()==(k,) and g.execute('select a,b from segments where key=?',(k,)).fetchone()[s]==typed,'wrong logical ID')
        seen.add(typed);logical.append(json.dumps([typed,k,s],ensure_ascii=True,separators=(',',':')));n+=1
    return n,hashlib.sha256(('\n'.join(sorted(logical))+'\n').encode()).hexdigest()
def run(geo,typed,output):
    need(str(output).endswith('.partial.jsonl') and not output.exists(),'not a new private projection')
    g=ro(geo);t=ro(typed); pin=hashfile(typed);meta=prepare(g,t,geo);ones=single(g)
    with tempfile.TemporaryDirectory(dir=output.parent) as td:
        tmp=Path(td)/'sparse.jsonl';count=0
        with tmp.open('w') as f:
            for v in proof(g,t,pin,ones):
                f.write(json.dumps(v,separators=(',',':'))+'\n');count+=1
        with tmp.open() as r:
            n,lhash=reread(g,t,pin,map(json.loads,r),ones)
        need(n==count,'changed readback');os.link(tmp,output)
    g.close();t.close()
    return dict(profile=meta['profile'],layout=meta['layout'],staged_parcel_limit=meta.get('staged_parcel_limit'),source_degree_one=len(ones),scoped_held_candidates=n,authorized_dated_fragments=0,source_nodes_without_fragment=len(ones)-n,scope='candidate masks for counterfactual comparison, NOT authorized data. Not proof of national source closure, head placement, complete S4 or routing',logical_projection_sha256=lhash,physical_projection_sha256=hashfile(output),input_spans_sha256=pin,new_complete_heads=0,native_acceptance=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('geometry','spans','output'):p.add_argument(key,type=Path)
    a=p.parse_args();print(json.dumps(run(a.geometry,a.spans,a.output),sort_keys=True))
