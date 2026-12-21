"""Independent, partial dated city search through host EditionSession. Never treats detached S5/S7 as MP0."""
from contextlib import ExitStack,closing
import argparse,hashlib,json,sqlite3,struct,time
from pathlib import Path
from container_reader_028 import coords,need
from resource_provider_028 import Provider,baseline
from qualify_028 import external,hp,entry,ROLE
PINS={
 ('dnipro','a'):'f8d8bba7ef57e5a71f053d5b4ac51cc154feec527c5913e843e91d2d9b3d03b3',
 ('dnipro','b'):'83a6700f8b8e97c4c3ca99e7021b00245c529e9c241cfa70027cf0ffbe45e0e5',
 ('kryvyi-rih','a'):'a0056033db3bc24e1c8dcd97160302b40a5026a255e7f767d6b27a0649b727ac',
 ('kryvyi-rih','b'):'79c668b08b82a7beccf9ab6b5ab1105eeea04a1ab412137c3b791ed44372fcf4'}
NAT='e08b4a8f88711aea8d8c9fa89b4eb161708c79a9290e30a6aee5cf748853a881'
def run(base,search_root,field_root,out,city,layout):
    name=city+'-'+layout+'.NON_DRIVABLE';s=search_root/name;d=field_root/name
    searchpin=PINS[city,layout];m=external(s/'EDITION.json',searchpin);dom=m['domain'];t=time.monotonic()
    need((m['schema'],m['layout'],m['s8'],m['native'],dom['profile'],dom['source_sha256'])==('omega028/author-city/1',layout,0,False,city,NAT),'unqualified dated city scope')
    o=external(d/'BUILD.json',dom['fields_sha256'])
    need((o['profile'],o['layout'],o['geometry_sha256'],o['source_sha256'],o['mp0_emitted'],o['native_permissions'])==(city,layout,dom['geometry_sha256'],dom['regional_source_sha256'],False,0),'wrong field edition')
    rolefiles={k:k+'.NON_DRIVABLE.'+('raw' if k=='RD' else 'zip1') for k in ROLE}
    files={k:entry(s/f,m['files'][f]) for k,f in rolefiles.items()}
    for key,f in [('S7','S7.fragment'),('S7.SPANS','S7-spans.json')]:
        files[key]=entry(s/f,m['files'][f])
    for k in ('S5','S0'):files[k]=entry(d/(k+'.body'),o['artifacts'][k+'.body']['sha256'])
    need(hp(d/'slots.sqlite')==o['artifacts']['slots.sqlite']['sha256'],'wrong slot-index generation')
    reg=baseline(base);store=out/name;pin=reg.pack(base,store,city,dom['geometry_sha256'],layout,files)
    with ExitStack() as stack:
        v=Provider(stack.enter_context(reg.Bundle(base,store,pin)));q=v.bind_contract(edition_pin=pin,geometry_sha256=dom['geometry_sha256'],layout=layout,members={k:p[2] for k,p in files.items()})
        data={};civic={};prefix=None
        for role,kind in ROLE.items():
            with (v.open_member(q[role]) if role=='RD' else v.open_zip1(role,expected_sha256=q[role].sha256)) as f:
                h=f.read(94);need(len(h)==94 and (prefix is None or h[:84]==prefix),'unequal civic header');prefix=h[:84]
                need(h[16:32]==b'CITY SEARCH 028'.ljust(16,b'\0'),'not an authored dated-city search family')
                typ,n,logical=struct.unpack_from('<HII',h,84);need(typ==kind and 94<=logical<=1048576,'bad role')
                b=f.read(logical-94);need(len(b)==logical-94 and not f.read(1),'actual civic extent')
                civic[role]=dict(entries=n,physical_sha256=q[role].sha256,logical_sha256=hashlib.sha256(h+b).hexdigest())
                data[role]=b
        rd=list(struct.iter_unpack('<II4i36s',data['RD']));rl=list(struct.iter_unpack('<I3x46s8x',data['RL']))
        need(len(rd)==len(rl)==civic['RD']['entries']==civic['RL']['entries'] and set(s[0] for s in rl)==set(range(len(rd))),'RD/RL domain')
        txt=lambda z:z.split(b'\0',1)[0]
        for i,lex in rl:need(txt(lex)==txt(rd[i][-1]) and rd[i][0]==0,'RL physical RD mismatch')
        head,citytext,of=struct.unpack('<I36sI',data['CL'])
        need(head==of==0 and txt(citytext)==dom['name:en'].upper().encode('ascii'),'CL binding')
        tid,cty=struct.unpack('<I30x76s68x',data['CTY']);need(tid==0 and txt(cty)==txt(citytext),'CTY identity')
        so=stack.enter_context(v.open_member(q['S0']));sf=stack.enter_context(v.open_member(q['S5']));ss=stack.enter_context(v.open_member(q['S7']))
        with v.open_member(q['S7.SPANS']) as f:spans=json.load(f)
        db=stack.enter_context(closing(sqlite3.connect((d/'slots.sqlite').resolve().as_uri()+'?mode=ro&immutable=1',uri=True)))
        linked=[];cursor=0;prev=-1;seen=set()
        for panel,at,n in spans:
            need(at==cursor and panel>prev and n>0,'illegal S7 span');prev=panel;cursor+=7*n
            base0,n0,base5,n5=db.execute('select s0off,s0size,s5off,s5size from panels where panel=?',(panel,)).fetchone()
            so.seek(base0);sf.seek(base5);raw=sf.read(n5);nodes=list(db.execute('select node,x,y from s0 where panel=? order by slot',(panel,)))
            points=coords(so.read(n0),len(nodes),True);need(points==[r[1:] for r in nodes],'wrong detached physical S0')
            ids={s:(k,a,b) for s,k,a,b in db.execute('select slot,key,a,b from s5 where panel=?',(panel,))}
            ss.seek(at);sl=ss.read(7*n);need(len(sl)==7*n,'truncated S7 span')
            last=-1
            for slot,tag,rid in struct.iter_unpack('<HBI',sl):
                need(tag==0 and rid<len(rd) and last<slot and slot in ids and 8*(slot+1)<=n5,'unknown dated S7 physical references')
                last=slot;u,w,metric=struct.unpack_from('<HHI',raw,slot*8);k,aa,bb=ids[slot]
                need(u<len(nodes) and w<len(nodes) and metric>0 and (nodes[u][0],nodes[w][0])==(aa,bb),'foreign S5 vertices')
                linked.append((k,rid));seen.add(rid)
        need(cursor==q['S7'].size and ss.read(1)==b'' and seen==set(range(len(rd))),'orphan RD or trailing S7')
        try:v.open_member('MP0')
        except FileNotFoundError:pass
        else:raise AssertionError('partial bundle wrongly exposes full MP0')
        logical=hashlib.sha256(json.dumps(sorted(linked),ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
    return dict(profile=city,layout=layout,edition_pin=pin,external_search_pin=searchpin,fields_sha256=dom['fields_sha256'],
                dated_source_sha256=NAT,geometry_sha256=dom['geometry_sha256'],civic=civic,physical_extent_bytes=sum(i[1] for i in files.values()),
                physical_s7_read=len(linked),nonempty_s7_spans=len(spans),rd_count=len(rd),logical_s7_to_source_key_sha256=logical,
                actual_typed_ends_verified=2*len(linked),full_mp0_absence_enforced=True,permissions_added=0,s8=0,native_accepted=False,
                elapsed_seconds=round(time.monotonic()-t,3),nature='six complete LAB search resources + detached S7/S5/S0 + span metadata; no native map')
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for k in ('base','search_root','field_root','out'):p.add_argument(k,type=Path)
    args=p.parse_args();rows=[run(**vars(args),city=c,layout=l) for c,l in PINS]
    for i in (0,2):
        need(rows[i]['logical_s7_to_source_key_sha256']==rows[i+1]['logical_s7_to_source_key_sha256'] and rows[i]['edition_pin']!=rows[i+1]['edition_pin'],'physical city twins differ logically')
    print(json.dumps(dict(schema='o28/dated-provider/1',runs=rows,native_accepted=False),indent=2,sort_keys=True))
