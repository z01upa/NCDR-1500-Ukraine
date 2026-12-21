"""Read fused S5 bytes; compile ordinary compact S4 degree+end bits and active arms.
Check complete-history source traces against physically decoded typed S0/S2 and retain holes."""
import argparse,collections,contextlib,hashlib,json,os,sqlite3,struct,tempfile
from pathlib import Path
from dated_mp0_029 import fp,need,ro,dump,setup,verify
from e5_review_029 import LPIN
from historical_029 import RULES
def arm_join(base,geo,ed,rules,out):
    need(fp(rules) in (LPIN,RULES),'unqualified rule ledger');mod,n,xy,rq,metric=setup(base);pin,prof=mod.qualify(n,geo)
    expected='h26' if fp(rules)==RULES else 'multiregion-windows';need(prof['profile']==expected,'wrong source rules for this region')
    need(out.name.endswith('.NON_DRIVABLE.sqlite') and not out.exists(),'expected fresh private target');source_rules=[json.loads(l) for l in open(rules)];wanted={tok[:-1] for r in source_rules for tok in r['ordered_edges'] or ()}
    checked=verify(base,geo,ed);layout=checked['layout'];q=collections.Counter();endchoices=collections.defaultdict(list);record_ids=collections.defaultdict(list);control=collections.Counter()
    records=hashlib.sha256()
    with tempfile.TemporaryDirectory(dir=out.parent) as temp,contextlib.closing(sqlite3.connect(ro(geo),uri=True)) as src,contextlib.closing(sqlite3.connect(ro(ed),uri=True)) as physical:
        stage=Path(temp)/'stage'; private_map=Path(temp)/'trace.jsonl'
        with contextlib.closing(sqlite3.connect(stage)) as w:
            w.execute('create table s4(parcel int,slot int,node int,firstbyte int,active_arms blob,primary key(parcel,slot)) without rowid')
            degrees=dict(src.execute('select id,count(*) from (select a id from segments union all select b from segments) group by id'));reader=n.support('h26')
            for parcel,n0,n2,s0,s2,spans,flags in physical.execute('select * from pages order by parcel'):
                local=dict(physical.execute('select slot,node from nodes where parcel=? and foreign_bit=0',(parcel,)))
                foreign=dict(physical.execute('select slot,node from nodes where parcel=? and foreign_bit=1',(parcel,)))
                # Edition has already passed exact geometry/key readback, but decode physical ends, not source XY incidence.
                pts=reader.xy_section(s0,n0,False);need(len(pts)==len(local),'S0 count')
                incid=collections.defaultdict(list)
                for slot,k,other in physical.execute('select slot,key,other from slots where parcel=? order by slot',(parcel,)):
                    u,v,word=struct.unpack_from('<HHI',spans,8*slot);tag,=struct.unpack_from('<H',flags,2*slot);arms=[]
                    for side,(index,external) in enumerate(((u,tag&0x1000),(v,tag&0x2000))):
                        if external:arms.append((foreign[index],None))
                        else:incid[index].append((slot,side));arms.append((local[index],(parcel,index)))
                    if k in wanted:endchoices[k].append(arms);record_ids[k].append((parcel,slot))
                for index,rr in incid.items():
                    node=local[index];degree=len(rr)
                    if degree!=degrees[node]:q['incomplete_scoped_incidence']+=1;continue
                    if degree not in (1,2):q['unqualified_arm_order_arity']+=1;continue
                    head=degree|sum(side<<(4+i) for i,(slot,side) in enumerate(rr));links=b''.join(struct.pack('<H',slot) for slot,_ in rr)
                    w.execute('insert into s4 values(?,?,?,?,?)',(parcel,index,node,head,links));q['degree_'+str(degree)]+=1
            w.commit()
            with private_map.open('w') as record_file:
                for r in source_rules:
                    seq=r['ordered_edges']
                    if not seq:
                        record_file.write(dump(dict(relation=r['source_relation'],binding=r['source_binding'],state='HELD_SOURCE_NO_ORDERED_CHAIN',physical_sequence=None,native_oem_encoding=False))+'\n');continue
                    options=[];missing=0
                    for tok in seq:
                        dd=endchoices.get(tok[:-1],[]);legs=dd if tok[-1]=='+' else [z[::-1] for z in dd]
                        if not dd:missing+=1
                        options.append(legs)
                    if missing:state='MISSING_ACTUAL_S5_SUBFIELDS'
                    else:
                        compact=0
                        for turn,(left,right) in enumerate(zip(options,options[1:])):
                            a={end[1] for _,end in left if end[1] is not None};b={beg[1] for beg,_ in right if beg[1] is not None}
                            need(len(a&b)==1,'bound source turn does not match unique typed S0 head')
                            point=next(iter(a&b));query=w.execute('select node,firstbyte,active_arms from s4 where parcel=? and slot=?',point).fetchone()
                            if query:
                                node,head,binary=query;need((head&15)==len(binary)//2,'S4 span count')
                                # Decode the actual arm bytes afresh and ensure BOTH relation legs incident.
                                armkeys=[]
                                for i,(slot,) in enumerate(struct.iter_unpack('<H',binary)):
                                    hit=physical.execute('select key from slots where parcel=? and slot=?',(point[0],slot)).fetchone();need(hit,'unknown slot in S4');armkeys.append(hit[0])
                                need(seq[turn][:-1] in armkeys and seq[turn+1][:-1] in armkeys,'trace leg not referenced by physical S4 arm')
                                compact+=1
                        state='ALL_S5_SPANS_AND_TYPED_JOINS';control['joins_with_emitted_compact_heads']+=compact;control['all_joins_with_emitted_compact_heads']+=int(compact==len(seq)-1)
                    control[state]+=1;control[r['source_binding']+'/'+state]+=1;records.update((dump([r['source_relation'],state])+'\n').encode())
                    record_file.write(dump(dict(relation=r['source_relation'],binding=r['source_binding'],state=state,physical_sequence=[dict(direction=z[-1],source_edge=z[:-1],placements=record_ids.get(z[:-1],[])) for z in seq],native_oem_encoding=False))+'\n')
        # Independent pass: recover incident side from S5 fields, node binding and DEGREE directly from source.
        with contextlib.closing(sqlite3.connect(ro(stage),uri=True)) as test:
            verified=0
            for parcel,span,flags in physical.execute('select parcel,span5,typebits from pages order by parcel'):
                incoming=collections.defaultdict(list)
                for i,(u,v,word) in enumerate(struct.iter_unpack('<HHI',span)):
                    bits,=struct.unpack_from('<H',flags,2*i)
                    if not bits&4096:incoming[u].append((i,0))
                    if not bits&8192:incoming[v].append((i,1))
                observed={}
                for index,node,first,arms in test.execute('select slot,node,firstbyte,active_arms from s4 where parcel=?',(parcel,)):
                    rr=sorted(incoming[index]);need((first&15)==len(rr)==degrees[node] and len(rr) in (1,2),'incomplete arity')
                    decoded=[(v[0],(first>>(4+i))&1) for i,v in enumerate(struct.iter_unpack('<H',arms))]
                    need(rr==decoded and first>>(4+len(rr))==0,'wrong S4 side/order or absent arm');observed[index]=node;verified+=1
                nodes=dict(physical.execute('select slot,node from nodes where parcel=? and foreign_bit=0',(parcel,)))
                need(set(observed)=={idx for idx,arr in incoming.items() if len(arr)==degrees[nodes[idx]] and len(arr) in (1,2)},'qualified S4 head omitted')
            need(verified==q['degree_1']+q['degree_2'],'S4 record count')
        os.link(stage,out);os.link(private_map,Path(str(out)+'.private.jsonl'))
    return dict(source=pin,layout=layout,source_rule_pin=fp(rules),mp0_fields_pin=fp(ed),active_s4_spans=dict(q),active_s4_file_sha256=fp(out),physical_bindings=dict(control),rule_results_sha256=records.hexdigest(),private_rule_physical_mapping_sha256=fp(Path(str(out)+'.private.jsonl')),full_s4_section=False,complete_s5=False,permissions=0,native_transitions=0,scope='Partial S4 byte 0 and active slot indices only. Two-arm ordering is a LAB convention, not a demonstrated stock ordering. Opaque byte +1/tail, larger arities, S5 control words and OEM movements are not supplied.')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('base','geometry','partial','ledger','out'):p.add_argument(k,type=Path)
    print(json.dumps(arm_join(*vars(p.parse_args()).values()),sort_keys=True,indent=2))
