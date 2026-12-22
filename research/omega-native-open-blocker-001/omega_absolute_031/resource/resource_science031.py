"""Read ordinary GIS resources from SHA-pinned regional originals. Public aggregates only.
Selection controls are not routing, native execution, or a media writer."""
import argparse, collections, functools, hashlib, itertools, json, os, re, struct, sys, runpy
from pathlib import Path

TREE=Path('research/omega-native-open-blocker-001')
S=struct.Struct
def check(v,error):
    if not v: raise ValueError(error)
def js(o):return json.dumps(o,sort_keys=True,indent=2)
def sha(b):return hashlib.sha256(b).hexdigest()
def edition(repo,path,code):
    writer=runpy.run_path(str(Path(__file__).with_name('RESOURCE-COMPILERS-031.py')))
    b=repo/TREE
    for rel in ('genesis_001','map_factory_004','omega_absolute_006','omega_absolute_012/resources'):
        sys.path.insert(0,str(b/rel))
    import regional_metadata as media, resource_coherence as cf, pdx_secondary_mf6 as pd, physical_witness as pw
    from s8_layout_012 import Parcel
    with path.open('rb') as f:
        digest=hashlib.file_digest(f,'sha256').hexdigest()
        check(code in media.ISOS and code!='7190' and digest==media.ISOS[code],'unmatched original edition')
        pvd=media.read(f,32768,2048); root=media.directory(f,media.ir(pvd[156:190]))
        catalog=media.directory(f,root['DB'])
        def entry(role):
            items=[r for k,r in catalog.items() if k.endswith('.'+role)]
            check(len(items)==1,'missing/ambiguous GIS role '+role);return items[0]
        def member(role):
            data=media.read(f,*entry(role))
            return cf.zip1(data)[0] if data[:4]==b'zip\1' else data
        # Only project the ordinary prefix and transport of known GIS resources.
        # Never decode any tokens after the DB descriptor. Do not read other roles.
        zone=media.read(f,*catalog['ZONE.CFG'])
        m=re.match(rb'\s*([a-z]+)\s*=\s*([0-9.]+/DB)(?:\s|$)',zone)
        check(m,'ordinary ZONE prefix')
        toc=media.tocview(media.read(f,*root['CDROM.TOC']))
        stem=toc[b'db'].split(b'(',1)[0].strip().lower()
        check(stem and m.group(1)==stem,'stock ZONE stem vs TOC database')
        modes={r:('ZIP1' if media.read(f,entry(r)[0],4)==b'zip\1' else 'DIRECT') for r in ('PDX','IOF','IL','CT','CL','RT','RL','RD','CTY')}
        zone_report={'db_matches_toc':True,'ordinary_descriptor':m.group(2).decode(),
                     'ordinary_stem_digest':sha(stem),'resource_transports':modes,'present':True}
        mp_at,mp_len=entry('MP0'); h=media.read(f,mp_at,114)
        n=struct.unpack_from('<I',h,86)[0]
        check(n==struct.unpack_from('<H',h,112)[0] and 0<n<65536,'MP0 count')
        desc=list(struct.iter_unpack('<4iIHH',media.read(f,mp_at+114,24*n)))
        rd=member('RD'); io=member('IOF'); il=member('IL')
        nr=struct.unpack_from('<I',rd,86)[0]
        check(len(io)==94+6*nr and len(rd)==94+60*nr and io[:84]==il[:84]==rd[:84] and rd[48:64]==h[48:64],'mixed source or dimensions')
        # Decode real IL stream in forward order, independently of the IOF offsets.
        # Compare exact reconstructed physical directory; no metadata bytes retained.
        def observed_owners():
            cursor=94;rows_read=0
            for i in range(nr):
                original_offset, count=struct.unpack_from('<IH',io,94+i*6)
                if not original_offset:
                    check(count>>14==2,'unexpected implicit mode');yield 'implicit-reviewed', count&16383;continue
                sizes=[]
                for _ in range(count):
                    stop=il.find(0,cursor+11,min(len(il),cursor+57))
                    check(stop>cursor+11,'IL extent fracture');sizes.append(stop+1-cursor);cursor=stop+1;rows_read+=1
                yield 'explicit-reviewed',sizes
            check(cursor==len(il) and rows_read==struct.unpack_from('<I',il,86)[0],'IL logical coverage')
        rebuilt,end=writer['iof_table'](observed_owners())
        check(rebuilt==io[94:] and end==len(il),'conditional IOF field compilation differs')
        field_c={'iof_owner_count':nr,'iof_directory_bytes_exact':len(rebuilt),'il_row_count':struct.unpack_from('<I',il,86)[0]}
        @functools.lru_cache(maxsize=8192)
        def selected(owner):
            off,count=struct.unpack_from('<IH',io,94+6*owner)
            if not off:
                check(count>>14==2,'unrecognized implicit'); return None
            check(94<=off<len(il) and 2<=count<16384,'IL range')
            ans={}
            for j in range(count):
                t,head=struct.unpack_from('<II',il,off);end=il.find(0,off+11,min(len(il),off+57))
                check(t<nr and t!=owner and t not in ans and end>off+11,'IL directed row')
                ans[t]=head;off=end+1
            return ans
        @functools.lru_cache(maxsize=32768)
        def city(i):return struct.unpack_from('<I',rd,94+60*i)[0]
        neg=collections.Counter();ci=collections.Counter();stat=collections.Counter(); degree=collections.defaultdict(collections.Counter);dup=collections.defaultdict(set)
        # systematic spatial catalogue sample spread across the whole edition (not the first IL owners).
        ids=sorted({(j*n)//min(n,128) for j in range(min(n,128))})
        for panel in ids:
            *_,off,nraw,nstored=desc[panel]
            check(off+nstored<=mp_len,'MP0 span'); raw=pw.decode_parcel(media.read(f,mp_at+off,nstored),nraw)[1]; v=Parcel.read(raw)
            incidence=collections.defaultdict(list)
            for edge, (fl,unknown,a,c,metric) in enumerate(struct.iter_unpack('<HIHHI',v.sections[5])):
                for side,(ext,head) in enumerate(((bool(fl&4096),a),(bool(fl&8192),c))):
                    if not ext:incidence[head].append((edge,side))
            by=collections.defaultdict(set)
            for s,w in ((7,7),(8,11),(9,13)):
                for pos in range(0,len(v.sections[s]),w):
                    edge,form,road=struct.unpack_from('<HBI',v.sections[s],pos)
                    if form or s>7 and v.sections[s][pos+7]&15==15:continue
                    check(edge<v.idx[5][1] and road<nr,'membership outside graph')
                    by[edge].add(road)
            for head,arms in incidence.items():
                loc=10*head; deg=v.sections[4][loc]&15
                # exact incidence evidence, not geometric crossing
                if not 1<=deg<=8 or deg!=len(arms):continue
                ra=struct.unpack_from('<'+'H'*deg,v.sections[4],loc+(2 if deg<=4 else 4))
                bits=v.sections[4][loc]>>4 if deg<=4 else v.sections[4][loc+1]
                if {(r,(bits>>j)&1) for j,r in enumerate(ra)}!=set(arms):continue
                ci['heads_verified']+=1
                roads=collections.defaultdict(set)
                for e,_ in arms:
                    for r in by[e]: roads[r].add(e)
                physical=panel*4096+head
                for o in roads:
                    sel=selected(o)
                    if sel is None:continue
                    decisions=set();yes=[];no=[]
                    for t in roads:
                        if t==o or city(t)!=city(o) or not any(a!=z for a in roads[o] for z in roads[t]):continue
                        cat='selected_this_head' if sel.get(t)==physical else 'selected_different_head' if t in sel else 'absent_from_explicit_owner_list'
                        if cat=='selected_this_head':yes.append(t)
                        if cat=='absent_from_explicit_owner_list':no.append(t)
                        ci[cat]+=1;decisions.add(cat);degree[deg][cat]+=1
                        if selected(t) is not None and cat=='selected_this_head':
                            back=selected(t).get(o)
                            stat['reverse_is_absent' if back is None else 'reverse_other_head' if back!=physical else 'reverse_same_head']+=1
                        dup[(min(o,t),max(o,t))].add(physical)
                    if yes and no and not neg['wrong_directed_target_same_qualified_head_rejected']:
                        # Both have distinct physical arms, same city and same actual head. Re-read original
                        # owner bytes independent of the cached membership dictionary used to find them.
                        cursor,count=struct.unpack_from('<IH',io,94+6*o); pairs=[]
                        for _ in range(count):
                            pairs.append(struct.unpack_from('<II',il,cursor))
                            cursor=il.index(0,cursor+11)+1
                        def ok(target):
                            return (target,physical) in pairs
                        check(ok(yes[0]) and not ok(no[0]),'independent directed reader')
                        try:writer['semantic_selection'](ok(no[0]),True)
                        except ValueError:neg['wrong_directed_target_same_qualified_head_rejected']=1
                        else:raise AssertionError('semantically wrong neighbour accepted')
                    if 'selected_this_head' in decisions and 'absent_from_explicit_owner_list' in decisions:ci['same_owner_same_head_same_city_mixed_membership']+=1
        intersections={'parcel_count':n,'sampled_parcels':len(ids),'rows_by_outcome':dict(ci),'by_degree':dict(degree),'reciprocal_on_both_explicit':dict(stat),
                       'distinct_road_pairs_incident_multiple_heads_within_sample':sum(len(v)>1 for v in dup.values())}
        field_c['negative_qualified_same_head_wrong_direction']=ci['same_owner_same_head_same_city_mixed_membership']>0
        del rd,il,io
        data=member('PDX')
        tally=collections.Counter(); buckets=collections.Counter()
        cats=[]; extent=struct.unpack_from('>6i10I',data,94)
        for cat in pd.original_categories(data):
            cats.append([(index[0],[len(r.wire) for r in rows]) for index,rows in cat.secondary])
            # Scope: observed primary rows only. Unobserved POIs absent from both lists have no labels.
            primary=collections.Counter(row.wire for row in cat.primary)
            secondary=collections.Counter(r.wire for _,rows in cat.secondary for r in rows)
            tally['primary']+=sum(primary.values());tally['secondary']+=sum(secondary.values())
            tally['secondary_occurrences_without_matching_primary_occurrence']+=sum((secondary-primary).values())
            tally['primary_occurrences_without_secondary_occurrence']+=sum((primary-secondary).values())
            groups=collections.defaultdict(set); aliases=collections.defaultdict(lambda:collections.defaultdict(set))
            for row in cat.primary:
                fg=struct.unpack_from('>I',row.wire,len(row.wire)-12)[0]; isin=bool(secondary[row.wire])
                groups[row.city,row.x,row.y,fg].add(isin);aliases[row.without_city][row.city].add(isin)
            tally['category_city_xy_and_s5_strata']+=len(groups)
            tally['strata_with_secondary_selected_and_excluded_primary_identities']+=sum(len(v)>1 for v in groups.values())
            for scope in aliases.values():
                if len(scope)<2:continue
                chosen={i for i,states in scope.items() if True in states}
                buckets['multiple_owner_groups']+=1
                if len(chosen)==1:
                    if not neg['wrong_city_alias_same_projected_poi_rejected']:
                        canonical=next(iter(chosen));excluded=next(iter(set(scope)-chosen))
                        try:writer['semantic_selection'](excluded,canonical)
                        except ValueError:neg['wrong_city_alias_same_projected_poi_rejected']=1
                        else:raise AssertionError('wrong primary city alias accepted')
                    val=next(iter(chosen));buckets['exactly_one_owner_selected']+=1
                    buckets['selected_not_minimum_city_id']+=val!=min(scope);buckets['selected_not_maximum_city_id']+=val!=max(scope)
                else:buckets['not_exactly_one_owner_selected']+=1
        payload,span=writer['pdx_table'](cats);start,stop=extent[13],extent[15]
        check(payload==data[start:stop] and span==len(data)-stop,'conditional PDX bucket directory differs')
        field_c.update({'pdx_secondary_directory_bytes_exact':len(payload),'pdx_secondary_buckets':len(payload)//12,'pdx_secondary_payload_extent':span})
        return {'negative_mutations':dict(neg),'conditional_compilation':field_c,'edition':code,'source_sha256':digest,'pdx':{'context_membership':dict(tally),'city_alias_matched':dict(buckets)},'intersections':intersections,'zone':zone_report}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('repo',type=Path);p.add_argument('iso',type=Path);p.add_argument('cd')
    a=p.parse_args();print(js(edition(a.repo,a.iso,a.cd)))
