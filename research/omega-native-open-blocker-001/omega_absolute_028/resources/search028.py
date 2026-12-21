"""Regenerate six complete INERT LAB resource files from the pinned H26 source and the exact MP0 edition.
No original media identities, new permissions, digitised domains, S8 or native execution.
"""
import argparse, collections, hashlib, json, os, struct, sys, tempfile, zipfile
from pathlib import Path
D=Path('research/omega-native-open-blocker-001')
H26='a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36'
MP='2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f'
RD='21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108'
CTY='4705928cf468a44073f344da8a5ac8ddecc243183f3d4a0c0f5becd1fa7a40b3'
ROLES={'CT':20,'CL':19,'RT':22,'RL':21,'CTY':3,'RD':4}
def need(ok,msg):
    if not ok:raise ValueError(msg)
def js(obj):return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(',',':'))
def sh(b):return hashlib.sha256(b).hexdigest()
def hp(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def name(role):return role+'.NON_DRIVABLE.'+('raw' if role=='RD' else 'zip1')
def modules(repo):
    sys.path[:0]=[str(Path(repo)/D/s) for s in ('omega_absolute_026/resources','map_factory_002')]
    import resource_terms_026 as t, h26_metric_readback as h
    os.environ['OMEGA026_BASE']=str(Path(repo).resolve())
    need(hp(h.__file__)=='af03b278333fe65f4ec8d5b293e950205f21cbde8036b2dede922ce299d9a80d','unexpected MP0 reader')
    return *t.helpers(), h
def fence(mp_sha,layout,scope=b'H26 SEARCH 028'):
    need(layout in ('a','b') and scope in (b'H26 SEARCH 028',b'CITY SEARCH 028'),'unknown author scope or layout')
    # O17/O18 five 16-byte private labels + 4 reserved; no OEM identifier or version.
    return b''.join(x.ljust(16,b'\0') for x in (b'LAB NON_DRIVABLE',scope,('G'+mp_sha[:13]).encode(),('LAYOUT '+layout).encode(),b'NO-OEM-VERSION'))+bytes(4)
def initial(repo,archive,mp):
    wr,r,h=modules(repo);need(hp(archive)==H26,'H26 archive not pinned')
    with zipfile.ZipFile(archive) as z:
        rd=z.read('disabled/DUAL.NON_DRIVABLE.rdlogical')
        cty=r.unpack_physical(z.read('disabled/DUAL.NON_DRIVABLE.cty.zip1lab'))[0]
    need((sh(rd),sh(cty))==(RD,CTY),'wrong source dictionaries')
    town={};roads={}
    for off in range(94,len(cty),178):
        rec=cty[off:off+178];i,=struct.unpack_from('<I',rec)
        need(i==len(town) and not any(rec[4:34]+rec[110:]),'unsupported source CTY row')
        town[i]=r.text_slot(rec[34:110])
    for off in range(94,len(rd),60):
        rec=rd[off:off+60];c,a=struct.unpack_from('<II',rec)
        need(c in town and a==0,'unresolved RD type/suffix or owner')
        txt=rec[24:].partition(b'\x00')[0];need(txt and txt.isascii() and not any(rec[24+len(txt):]),'unknown RD encoding')
        roads[len(roads)]=(c,txt,struct.unpack_from('<4i',rec,8))
    reference=Path(repo)/D/'map_factory_002/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab'
    need(hp(reference)==MP,'missing exact MF002 road')
    raw=Path(mp).read_bytes();im=h.parse_mp0(raw,len(roads))
    # Storage reordering/recompression allowed, never infer equivalence from counts alone.
    if sh(raw)!=MP:
        ref=h.parse_mp0(reference.read_bytes(),len(roads))
        def contents(q):
            # S0/S2 allow equivalent run segmentation. All other payloads, including
            # unknown road bits, must remain byte-exact; catalogue offsets may relocate.
            starts=tuple(struct.unpack_from('<H',q.raw,4*i)[0] for i in range(11))+(len(q.raw),)
            noncoord=tuple((struct.unpack_from('<H',q.raw,4*i+2)[0],q.raw[starts[i]:starts[i+1]]) for i in range(11) if i not in (0,2))
            return q.bbox,q.positions,q.foreign,noncoord
        need(im.header[:90]==ref.header[:90] and im.header[94:]==ref.header[94:] and im.aux==ref.aux and len(ref.parcels)==len(im.parcels)
             and all(contents(s)==contents(t) for s,t in zip(im.parcels,ref.parcels,strict=True)),'different logical MP0 pages')
    cells=collections.defaultdict(list);coords=collections.defaultdict(list)
    for p,page in enumerate(im.parcels):
        for i,rdid in page.names.items():
            e=page.edges[i];xy=tuple((page.foreign if foreign else page.positions)[v] for foreign,v in e.ends)
            cells[rdid].append((p,i,*xy));coords[rdid].extend(xy)
    need(set(cells)==set(roads),'H26 RD without physical S7')
    derived={}
    for rd_id,points in coords.items():
        x,y=zip(*points);b=min(x),min(y),max(x)-min(x),max(y)-min(y)
        c,n,old=roads[rd_id];need(b==old,'source RD extent differs from physically owned road endpoints')
        derived[rd_id]=(c,n,b)
    return wr,r,town,derived,cells,sh(raw)
def quartet(town,roads,wr,layout):
    groups=collections.defaultdict(list)
    for i,(c,n,box) in roads.items():groups[c].append((n,i))
    order=sorted(groups,key=town.get);names=tuple(town[c] for c in order);ct,nc=wr.subtree(names)
    off={};rt=bytearray();rl=bytearray();nr=0
    for c in (order if layout=='a' else reversed(order)):
        items=sorted(groups[c]);names=tuple(x for x,i in items);trie,nn=wr.subtree(names)
        off[c]=len(rt);rt.extend(struct.pack('<III',nr,nr+len(items)-1,nn)+trie);nr+=len(items)
        for x,i in items:rl.extend(struct.pack('<I3x46s8x',i,x))
    return {'CT':(nc,ct),'CL':(len(order),b''.join(struct.pack('<I36sI',c,town[c],off[c]) for c in order)),
            'RT':(0,bytes(rt)), 'RL':(nr,bytes(rl))}
def build(repo,archive,mp,out,layout):
    need(out.name.endswith('.NON_DRIVABLE') and not out.exists(),'fresh non-driving output required')
    wr,_,town,roads,cells,mp_sha=initial(repo,archive,mp)
    bodies=quartet(town,roads,wr,layout)
    bodies['CTY']=(len(town),b''.join(struct.pack('<I30x76s68x',i,town[i]) for i in range(len(town))))
    bodies['RD']=(len(roads),b''.join(struct.pack('<II4i36s',roads[i][0],0,*roads[i][2],roads[i][1]) for i in range(len(roads))))
    with tempfile.TemporaryDirectory(dir=out.parent) as td:
        d=Path(td)/'new';d.mkdir()
        for role,(n,b) in bodies.items():
            raw=fence(mp_sha,layout)+struct.pack('<HII',ROLES[role],n,94+len(b))+b
            (d/name(role)).write_bytes(raw if role=='RD' else wr.wrap_zip1(raw))
        m={'schema':'omega028/physical-search-v1','layout':layout,'scope':'historical H26, private inert LAB files; no device acceptance','source_sha256':H26,
           'mp0_sha256':mp_sha,'real_s8':0,'native':False,'route_target':False,'disposition':'BLOCKER 001 / NO_GO',
           'files':{name(k):{'bytes':(d/name(k)).stat().st_size,'sha256':hp(d/name(k))} for k in sorted(ROLES)}}
        (d/'SEARCH.json').write_text(js(m)+'\n');os.rename(d,out)
    return m
def verify(repo,archive,mp,out,digest,city=None,street=None):
    need(hp(out/'SEARCH.json')==digest,'wrong search edition');m=json.loads((out/'SEARCH.json').read_bytes())
    _,r,town,roads,cells,mp_sha=initial(repo,archive,mp)
    need(m['schema']=='omega028/physical-search-v1' and mp_sha==m['mp0_sha256'] and H26==m['source_sha256'] and m['native'] is False and m['route_target'] is False and m['real_s8']==0 and m['disposition']=='BLOCKER 001 / NO_GO','wrong road/edition/scope')
    expected={name(k) for k in ROLES}
    need(set(m['files'])==expected and {p.name for p in out.iterdir()}==expected|{'SEARCH.json'},'incomplete or extra member')
    bodies={};counts={}
    for k,kind in ROLES.items():
        p=out/name(k);v=m['files'][p.name];need(not p.is_symlink() and p.is_file() and p.stat().st_size==v['bytes'] and hp(p)==v['sha256'],'corrupt member '+k)
        wire=p.read_bytes();raw=wire if k=='RD' else r.unpack_physical(wire)[0]
        n,b=r.envelope(raw,k,fence(mp_sha,m['layout']));bodies[k]=b;counts[k]=n
    rd=list(struct.iter_unpack('<II4i36s',bodies['RD']));crows=list(struct.iter_unpack('<I30s76s68s',bodies['CTY']))
    def val(b):
        term,_,tail=b.partition(b'\x00');need(term and not any(tail),'padded text invalid');return term
    need(len(rd)==counts['RD']==len(roads) and len(crows)==counts['CTY']==len(town),'dictionary size')
    for i,(c,word,*tail) in enumerate(rd):
        need(not word and roads[i]==(c,val(tail[-1]),tuple(tail[:4])),'RD bounds, label or owner')
    for i,(c,a,s,b) in enumerate(crows):need(c==i and not any(a+b) and val(s)==town[c],'CTY data')
    cl=list(struct.iter_unpack('<I36sI',bodies['CL']));labels=tuple(val(b) for c,b,pos in cl);tree=r.trie_read(bodies['CT'],labels)
    rl=list(struct.iter_unpack('<I3s46s8s',bodies['RL']));rt=bodies['RT'];seen=set();spans=[];slots=[];results=[]
    need(len(tree)==counts['CT'] and len(cl)==counts['CL']==len(town) and len(rl)==counts['RL']==len(roads) and not counts['RT'],'bad role count')
    for j,(c,label,pos) in enumerate(cl):
        need(town[c]==labels[j] and r.lookup(tree,labels,labels[j],exact=True)==(j,),'CT does not find CL city')
        lo,hi,n=struct.unpack_from('<3I',rt,pos);end=pos+12+n*14;need(lo<=hi<len(rl) and end<=len(rt),'bad RT extent')
        spans.append((pos,end));slots.append((lo,hi+1));subset=rl[lo:hi+1];words=tuple(val(w) for i,pad,w,pad2 in subset)
        need(tuple(sorted(set(words)))==words,'bad RL order');subtree=r.trie_read(rt[pos+12:end],words)
        for index,(i,pad,w,pad2) in enumerate(subset):
            need(not any(pad+pad2) and i not in seen and i in cells and (c,words[index])==roads[i][:2] and r.lookup(subtree,words,words[index],exact=True)==(index,),'unresolved or invalid street')
            seen.add(i)
            if city is not None and labels[j].decode('ascii')==city and words[index].decode('ascii')==street:
                results.append({'city':city,'street':street,'rd':i,'physical_s7_s5_ends':cells[i],'route_target':False})
    def covers(spans,total):
        cursor=0
        for a,b in sorted(spans):
            need(a==cursor and b>a,'overlap, gap or empty region');cursor=b
        need(cursor==total,'unreferenced extent')
    covers(spans,len(rt));covers(slots,len(rl));need(seen==set(roads),'incomplete RD domain')
    return {'search_manifest_sha256':digest,'mp0_sha256':mp_sha,'layout':m['layout'],'roles':sorted(ROLES),'city_domains':len(town),'rd':len(seen),
            'physical_s7':sum(map(len,cells.values())),'ends_checked':2*sum(map(len,cells.values())),
            'logical_chain_sha256':sh((js([(i,roads[i][0],roads[i][1].decode('ascii'),sorted(cells[i])) for i in sorted(cells)])+'\n').encode()),
            'query_results':results,'native':False,'fea_join':'separate consumer test','s8':0}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('op',choices=['build','verify','lookup'])
    for x in ('repo','archive','mp0','out'):p.add_argument('--'+x,type=Path,required=True)
    p.add_argument('--layout',choices=['a','b']);p.add_argument('--digest');p.add_argument('--city');p.add_argument('--street');a=p.parse_args()
    if a.op=='build':v=build(a.repo,a.archive,a.mp0,a.out,a.layout)
    else:
        need(a.digest and (a.op!='lookup' or (a.city and a.street)),'expected --digest and exact query')
        v=verify(a.repo,a.archive,a.mp0,a.out,a.digest,a.city,a.street)
    print(js(v))
if __name__=='__main__': main()
