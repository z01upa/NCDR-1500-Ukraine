"""Physical H26 intersection-candidate intake. Never infer IL from a common XY or S4.
No native files are emitted without independent catalogue membership/ordering and typed evidence.
"""
import argparse,collections,hashlib,itertools,json,struct
from pathlib import Path
from domains029 import deps,need,pin,js
def run(base,mp,search,manifestpin):
    s,reg=deps(base);wr,r,h=s.modules(base)
    p=search/'SEARCH.json';need(pin(p)==manifestpin,'wrong H26 edition');m=json.loads(p.read_bytes())
    need(pin(mp)==m['mp0_sha256'] and m['source_sha256']==s.H26 and not m['native'],'wrong MP0/edition')
    rp=search/s.name('RD');need(pin(rp)==m['files'][rp.name]['sha256'],'wrong RD')
    raw=rp.read_bytes();n,rd=r.envelope(raw,'RD',s.fence(m['mp0_sha256'],m['layout'])); owners=[row[0] for row in struct.iter_unpack('<II4i36s',rd)]
    img=h.parse_mp0(mp.read_bytes(),n);head=collections.Counter();partners=collections.defaultdict(set);paircounts=collections.Counter();byowner=collections.Counter();hh=hashlib.sha256()
    for panel,page in enumerate(img.parcels):
        for node,arms in sorted(page.heads.items()):
            names={page.names[edge] for edge in arms if edge in page.names};head[len(names)]+=1
            if len(names)<2:continue
            for a,b in itertools.combinations(sorted(names),2):
                if owners[a]!=owners[b]:byowner['different_city']+=1;continue
                byowner['same_city']+=1;paircounts[(a,b)]+=1;partners[a].add(b);partners[b].add(a)
                hh.update(struct.pack('<4I',a,b,panel,node))
    counts=collections.Counter(min(len(partners[k]),2) for k in range(n))
    return {'source_mp0_sha256':pin(mp),'source_search_sha256':manifestpin,'scope':'physical named S4 incidence only; candidates never IL membership',
            'rd':n,'s4_heads_by_distinct_named_rd_count':dict(sorted(head.items())),
            'candidate_pairs_per_head_by_owner':dict(byowner),'different_unordered_pairs_same_city':len(paircounts),
            'pairs_with_multiple_distinct_physical_heads':sum(n>1 for n in paircounts.values()),
            'owner_rd_by_number_distinct_same_city_peers':{'zero':counts[0],'one':counts[1],'two_or_more':counts[2]},
            'candidate_tuple_sha256':hh.hexdigest(),'owner_record_witnesses_in_current_source':0,'explicit_targets_issued':0,
            'why':'Same-city same-head incidence does not determine directional owner selection, explicit vs implicit row, chosen physical head, target order, or reviewed target metadata. Known explicit writer requires at least two distinct targets for each declared explicit owner. Opposite direction is never inferred.',
            'native':False,'new_s8':0}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('mp0',type=Path);p.add_argument('search',type=Path);p.add_argument('manifest_sha256');a=p.parse_args();print(js(run(a.base,a.mp0,a.search,a.manifest_sha256)))
