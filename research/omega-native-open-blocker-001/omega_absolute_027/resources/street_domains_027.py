"""Extend the physical street lexicon beyond roads with supported house claims, without new address claims."""
import argparse,collections,contextlib,json,os,sqlite3,struct,sys,tempfile,zipfile
from pathlib import Path
from civic_s7_027 import bind,imports,need,pin,js,H26,MP,RD,CP,sha,ro
def labels(repo,archive):
    c,_=imports(repo);a,t,w,wr,r=c.helpers(repo);need(pin(archive)==H26,'bad historic transaction')
    with zipfile.ZipFile(archive) as z:
        rd=z.read('disabled/DUAL.NON_DRIVABLE.rdlogical');need(sha(rd)==RD,'bad RD')
        n,rb=w.body(rd,4,60)
        raw={q:w.body(r.unpack_physical(z.read('disabled/DUAL.NON_DRIVABLE.'+q+'.zip1lab'))[0],k,stride)[1]
             for q,k,stride in [('ct',20,14),('cl',19,44),('rt',22,None),('rl',21,61),('cty',3,178)]}
    towns={};qualified={}
    cl=list(struct.iter_unpack('<I36sI',raw['cl']));words=tuple(w.slot(x[1]) for x in cl)
    ct=r.trie_read(raw['ct'],words)
    for city,term,off in cl:
        term=w.slot(term);hit=r.lookup(ct,words,term,exact=True)
        need(len(hit)==1 and cl[hit[0]][0]==city and struct.unpack_from('<I',raw['cty'],178*city)[0]==city and w.slot(raw['cty'][178*city+34:178*city+110])==term,'historic city chain')
        towns[city]=term;lo,hi,nodes=struct.unpack_from('<III',raw['rt'],off)
        need(lo<=hi<len(raw['rl'])//61,'historic street range')
        run=list(struct.iter_unpack('<I3s46s8s',raw['rl'][lo*61:(hi+1)*61]));names=tuple(w.slot(t) for i,p,t,q in run)
        trie=r.trie_read(raw['rt'][off+12:off+12+14*nodes],names)
        for j,(rd,p,_,q) in enumerate(run):
            need(rd<n and not any(p+q) and r.lookup(trie,names,names[j],exact=True)==(j,) and (city,rd) not in qualified,'historic road chain')
            need(struct.unpack_from('<II',rb,60*rd)==(city,0) and w.slot(rb[60*rd+24:60*(rd+1)])==names[j],'historic RD identity')
            qualified[city,rd]=names[j]
    return towns,qualified
def build(repo,archive,old,geo,civic,cp,mp0,mpin,out):
    c,f=imports(repo);a,t,w,wr,r=c.helpers(repo);towns,roads=labels(repo,archive)
    m,wire,runs=bind(repo,archive,old,geo,civic,cp,mp0,mpin,road_names=roads)
    rds={rd for i,k,rd in struct.iter_unpack('<HBI',wire)}; by=collections.defaultdict(list)
    for (city,rd),name in roads.items():
        if rd in rds:by[city].append((name,rd))
    need(out.name.endswith('.NON_DRIVABLE') and not out.exists(),'fresh laboratory output required')
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        d=Path(tmp)/'new';d.mkdir();cities=sorted(by,key=towns.get);ct=cl=rt=rl=b'';offset={};cnt=0
        need(cities,'WITHHELD: no source-concordant historical road owners in this physical scope')
        if cities:
            ct,_=wr.subtree(tuple(towns[x] for x in cities))
            for city in (cities if m['layout']=='a' else cities[::-1]):
                rr=sorted(by[city]);ws=tuple(s for s,i in rr);tree,n=wr.subtree(ws);offset[city]=len(rt)
                rt+=struct.pack('<III',cnt,cnt+len(rr)-1,n)+tree
                rl+=b''.join(struct.pack('<I3x46s8x',rd,x) for x,rd in rr);cnt+=len(rr)
            cl=b''.join(struct.pack('<I36sI',x,towns[x],offset[x]) for x in cities)
        for name,data in [('CT',ct),('CL',cl),('RT',rt),('RL',rl),('S7',wire)]: (d/(name+'.fragment')).write_bytes(data)
        (d/'s7-spans.json').write_text(js(runs)+'\n')
        # Reverse lookup from attested source name, not a transliteration. Keep aliases across owners.
        termrows=set()
        with contextlib.closing(ro(mp0/'slots.sqlite')) as slots,contextlib.closing(ro(geo)) as g:
            oldcity={rd:c for c,rd in roads};ways={(p,i):w for p,i,w in slots.execute('select panel,slot,way from s5')}
            selected=set()
            for p,off,count in runs:
                for i,mode,rd in struct.iter_unpack('<HBI',wire[off:off+count*7]):selected.add((ways[p,i],rd))
            for way,rd in selected:
                name,tags=g.execute('select name,tags from ways where id=?',(way,)).fetchone();v=json.loads(tags)
                for field in ('name','name:uk','name:en','name:uk-Latn'):
                    if isinstance(v.get(field),str) and v[field]:
                        termrows.add((oldcity[rd],rd,way,field,v[field]))
        (d/'name-evidence.jsonl').write_text(''.join(js(row)+'\n' for row in sorted(termrows)))
        result={'schema':'omega027-street-only-wire/1','archive_sha256':H26,'historic_rd_sha256':RD,'mp0_manifest_sha256':mpin,
                'civic_manifest_sha256':cp,'geometry_sha256':pin(geo),'layout':m['layout'],'eligible_rd_in_old_edition':len(roads),
                'physical_rd_with_s7':len(rds),'source_keys_with_s7':m['emitted_s7'],'logical_s7_sha256':m['logical_sha256'],
                'typed_source_label_observations':len(termrows),'input_s5':m['input_physical_s5'],'distinct_source_terms':len({row[-1] for row in termrows}),
                'explicit_label_field_counts':dict(collections.Counter(row[-2] for row in termrows)),
                'files':{p.name:{'sha256':pin(p),'bytes':p.stat().st_size} for p in sorted(d.iterdir())},
                'scope':'STREET_ONLY, DETACHED BODIES; HISTORIC CTY/RD; NO HOUSE CLAIM, VEHICLE OR OEM FONT','real_s8':0,'release':'BLOCKER 001 / NO_GO',
                'attribution':'© OpenStreetMap contributors, ODbL 1.0'}
        (d/'STREET-EDITION.json').write_text(js(result)+'\n');os.rename(d,out)
    return result
def check(repo,civic,mp0,d,mpin,sp):
    c,_=imports(repo);a,t,w,wr,r=c.helpers(repo);need(pin(d/'STREET-EDITION.json')==sp,'wrong street edition')
    m=json.loads((d/'STREET-EDITION.json').read_bytes()); need(m['mp0_manifest_sha256']==pin(mp0/'BUILD.json')==mpin and
        m['civic_manifest_sha256']==pin(civic/'MANIFEST.json')==CP[m['layout']],'mixed generation')
    for n,v in m['files'].items():need(pin(d/n)==v['sha256'] and (d/n).stat().st_size==v['bytes'],'corrupt street artifact')
    cl=list(struct.iter_unpack('<I36sI',(d/'CL.fragment').read_bytes()));cw=tuple(w.slot(t) for c,t,o in cl)
    indexes={};allnames=collections.defaultdict(set);coverage=collections.Counter()
    if cl:
        tree=r.trie_read((d/'CT.fragment').read_bytes(),cw);rt=(d/'RT.fragment').read_bytes();rl=(d/'RL.fragment').read_bytes()
        for j,(city,_,off) in enumerate(cl):
            need(r.lookup(tree,cw,cw[j],exact=True)==(j,),'CT failed')
            lo,hi,n=struct.unpack_from('<III',rt,off);rr=list(struct.iter_unpack('<I3s46s8s',rl[lo*61:(hi+1)*61]))
            names=tuple(w.slot(t) for i,p,t,q in rr);nodes=r.trie_read(rt[off+12:off+12+n*14],names)
            for i,(rd,p,s,q) in enumerate(rr):
                need(not any(p+q) and r.lookup(nodes,names,names[i],exact=True)==(i,) and rd not in indexes,'bad RT/RL')
                indexes[rd]=city;allnames[names[i]].add(city)
    fields=(d/'S7.fragment').read_bytes();keys=[]; seen=set();lastp=-1;end=0
    with contextlib.closing(ro(mp0/'slots.sqlite')) as db:
        for p,o,n in json.loads((d/'s7-spans.json').read_bytes()):
            need(p>lastp and o==end and n>0 and o+n*7<=len(fields),'invalid sparse S7 spans');lastp=p;end=o+n*7
            slots=dict(db.execute('select slot,key from s5 where panel=?',(p,)));lasti=-1
            for i,kind,rd in struct.iter_unpack('<HBI',fields[o:end]):
                need(i>lasti and kind==0 and rd in indexes and i in slots,'invalid S7 row');lasti=i
                k=slots[i];need(k not in seen,'duplicate physical owner key');seen.add(k);keys.append((k,rd));coverage[rd]+=1
        need(end==len(fields),'S7 trailing bytes')
    need(set(indexes)==set(coverage) and sha((js(sorted(keys))+'\n').encode())==m['logical_s7_sha256'],'wrong road coverage')
    return {'manifest_sha256':sp,'checked_s7':len(keys),'checked_exact_rd_lookups':len(coverage),'shared_spellings_across_domains':sum(len(s)>1 for s in allnames.values()),'source_terms_sha256':m['files']['name-evidence.jsonl']['sha256'],'oem':False}
def lookup(repo,civic,mp0,d,mpin,sp,city,street):
    # Verify every physical dependency before consuming the independent administrative index.
    check(repo,civic,mp0,d,mpin,sp)
    c,_=imports(repo);a,t,w,_,r=c.helpers(repo);choice=a.SETTLEMENT_ALIASES.get(a.name_key(city))
    cl=list(struct.iter_unpack('<I36sI',(d/'CL.fragment').read_bytes()));cw=tuple(w.slot(n) for owner,n,off in cl)
    answer={'physical':[],'historic_rd':[],'scope':'STREET_EXTENT_ONLY','house_claims_added':0,'s8':False,'route_target':False}
    if choice is None or not cw:return answer
    cityhit=r.lookup(r.trie_read((d/'CT.fragment').read_bytes(),cw),cw,a.CITY_INFO[choice][3].encode(),exact=True)
    if len(cityhit)!=1:return answer
    owner,_,off=cl[cityhit[0]];need(owner==choice,'city owner mismatch')
    rt=(d/'RT.fragment').read_bytes();lo,hi,n=struct.unpack_from('<III',rt,off)
    run=list(struct.iter_unpack('<I3x46s8x',(d/'RL.fragment').read_bytes()[lo*61:(hi+1)*61]))
    ws=tuple(w.slot(s) for rd,s in run);trie=r.trie_read(rt[off+12:off+12+14*n],ws)
    aliases=set();key=a.name_key(street)
    with (d/'name-evidence.jsonl').open() as h:
        for line in h:
            c0,rd,way,field,term=json.loads(line)
            if c0==choice and a.name_key(term)==key:aliases.add(rd)
    words={ws[i] for i,(rd,s) in enumerate(run) if rd in aliases}
    if key and key.isascii():words.add(key.upper().encode())
    ids={run[i][0] for term in words for i in r.lookup(trie,ws,term,exact=True)};answer['historic_rd']=sorted(ids)
    wire=(d/'S7.fragment').read_bytes()
    with contextlib.closing(ro(mp0/'slots.sqlite')) as db:
        for p,o,n in json.loads((d/'s7-spans.json').read_bytes()):
            for s,mode,rd in struct.iter_unpack('<HBI',wire[o:o+7*n]):
                if rd in ids:
                    k=db.execute('select key from s5 where panel=? and slot=?',(p,s)).fetchone()[0]
                    answer['physical'].append({'key':k,'panel':p,'slot':s,'historic_rd':rd})
    answer['physical'].sort(key=lambda z:z['key'])
    return answer
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('repo',type=Path);p.add_argument('action',choices=['build','check','lookup'])
    for x in ('civic','mp0','out','historical','geometry','archive'):p.add_argument('--'+x,type=Path)
    for x in ('mp0-pin','civic-pin','street-pin'):p.add_argument('--'+x)
    p.add_argument('--city');p.add_argument('--street')
    a=p.parse_args()
    if a.action=='lookup':
        print(js(lookup(a.repo,a.civic,a.mp0,a.out,a.mp0_pin,a.street_pin,a.city,a.street)));raise SystemExit
    result=(build(a.repo,a.archive,a.historical,a.geometry,a.civic,a.civic_pin,a.mp0,a.mp0_pin,a.out) if a.action=='build' else check(a.repo,a.civic,a.mp0,a.out,a.mp0_pin,a.street_pin))
    print(js(result))
