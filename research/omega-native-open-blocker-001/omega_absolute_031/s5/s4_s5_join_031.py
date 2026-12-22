"""Non-generative dry-run: candidate S4 incidence sidecar → qualified S5/empty S10 for source leaves. An observed edge join is not evidence of a one-arm OEM S4 head."""
import argparse,collections,hashlib,json
from pathlib import Path
from dated_mp0_031 import SCOPE,fp,need,readonly
def check_pair(geo,parent,ext,heads):
    pin=fp(parent);allrows=[json.loads(v) for v in Path(heads).read_text().splitlines()]
    with readonly(geo) as g,readonly(parent) as p,readonly(ext) as x:
        xm=dict(x.execute('select * from inputs'));pm=dict(p.execute('select * from meta'))
        need(xm['scope']==SCOPE and xm['partial_sha256']==pin and fp(geo)==xm['source_geometry']==pm['geometry'],'mixed source or edition')
        deg=collections.Counter()
        for a,b in g.execute('select a,b from segments'):deg[a]+=1;deg[b]+=1
        def check_rows(rows):
            observed=set();logical=set();sc=collections.Counter()
            for r in rows:
                parcel,nid,s0=r['parcel'],r['typed_node'],r['local_s0_slot'];hs=r['head_relative_candidate_masks'];need(r['classification']=='HELD_LOCAL_INCIDENCE_ONLY' and r['physical_emission_authorized'] is False,'unjustified S4 status');need(r['edition']==pin,'S4 edition')
                need(len(hs)==3 and [(q[0],q[1]) for q in hs]==[(0,31),(2,255),(3,255)],'wrong S4 sparse mask fields')
                side=(hs[0][2]>>4)&1;edge=hs[1][2]+256*hs[2][2];need((hs[0][2]&15)==1 and hs[0][2]==(1+16*side) and all(0<=q[2]<=255 for q in hs[1:]) and (side,edge)==(r['side'],r['physical_s5_slot']),'S4 mask/address')
                need((parcel,s0) not in observed and deg[nid]==1 and p.execute('select node from nodes where parcel=? and foreign_bit=0 and slot=?',(parcel,s0)).fetchone()==(nid,),'S4 typed leaf')
                row=p.execute('select key from slots where parcel=? and slot=?',(parcel,edge)).fetchone();need(row==(r['edge'],),'S4 points to different logical S5')
                need(g.execute('select a,b from segments where key=?',row).fetchone()[side]==nid,'S4 wrong logical side')
                n,mask,word,s10n,body=x.execute('select nS5,known_mask,known_values_le16,nS10,s10 from masked_s5_s10 where parcel=?',(parcel,)).fetchone()
                need(0<=edge<n and mask==0xb000 and s10n==0 and len(body)==2 and int.from_bytes(body,'little')==len(body),'extension shape table / field qualification')
                val=int.from_bytes(word[edge*2:edge*2+2],'little')
                need((val & 0x8000)==0 and ((val>>(12+side))&1)==0,'leaf endpoint not in local S0')
                spans=p.execute('select span5 from pages where parcel=?',(parcel,)).fetchone()[0]
                need(int.from_bytes(spans[8*edge+2*side:8*edge+2*side+2],'little')==s0,'actual S5 local index mismatch')
                observed.add((parcel,s0));logical.add((r['edge'],side,nid));sc['joins']+=1
            # Independent degree via source (not inferred from emitted heads).
            complete={(pa,s) for pa,s,node in p.execute('select parcel,slot,node from nodes where foreign_bit=0') if deg[node]==1}
            need(observed==complete,'missing or extra qualified leaf')
            return dict(sc,logical_sha256=hashlib.sha256(json.dumps(sorted(logical),separators=(',',':')).encode()).hexdigest())
        result=check_rows(allrows);need(allrows,'join not exercised')
        negative={}
        for label,poly in [('unsupported_promotion',[{**allrows[0],'physical_emission_authorized':True}]+allrows[1:]),('omitted_last_leaf',allrows[:-1]),('crossed_side',[{**allrows[0],'side':1-allrows[0]['side']}]+allrows[1:]),('duplicate_leaf',allrows+[allrows[0]])]:
            try:check_rows(poly)
            except ValueError as ex:negative[label]=str(ex)
            else:raise ValueError('negative not rejected')
    return dict(**result,source_sha256=xm['source_geometry'],o29_partial_sha256=pin,s4_mask_file_sha256=fp(heads),s5_extension_sha256=fp(ext),negative_controls=negative,generated_S4_heads=0,eligible_for_S4_generation=False,scope='HELD_DRY_RUN: candidate incidence fields in a host sidecar joined to qualified physical S5 slots. Source degree 1 does not establish an OEM one-arm head. No S4 generation, native result or road permission.')
if __name__=='__main__':
    q=argparse.ArgumentParser();q.add_argument('geo',type=Path);q.add_argument('parent',type=Path);q.add_argument('ext',type=Path);q.add_argument('heads',type=Path);a=q.parse_args();print(json.dumps(check_pair(a.geo,a.parent,a.ext,a.heads),sort_keys=True,indent=2))
