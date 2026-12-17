"""Compare structural PDX key hypotheses using aggregate counts only."""
import json,sys
from collections import Counter,defaultdict
from pathlib import Path
from hashlib import sha256
from pdx_inspect import FIELDS,CAT,INDEX,inflate,string,row,inspect

def stats(path):
    raw=path.read_bytes()
    d,_=inflate(raw)
    audit=inspect(d)
    *_,nc,ci,ni,i1,nr,df,ni2,i2,u,df2=FIELDS.unpack_from(d,94)
    ids=list(INDEX.iter_unpack(d[i1:df])); at=ci
    total=0; hypotheses=Counter(); modes=Counter(); bycity=defaultdict(Counter); across=defaultdict(Counter); bymode=defaultdict(Counter); bucket_stats=Counter()
    for _ in range(nc):
        _,at=string(d,at,i1)
        code,rows,count,rel,dx,dy,nx,ny,n2,rel2,mode=CAT.unpack_from(d,at);at+=CAT.size
        keys=[]; city_minmax=[]; prev=None
        for ind in range(rel//12,rel//12+count):
            key,n,off=ids[ind]; keys.append(key); bucket_cities=set(); per_city=Counter()
            end=df+ids[ind+1][2] if ind+1<len(ids) else i2
            p=df+off
            for _ in range(n):
                r,p=row(d,p,end); total+=1
                modes[mode]+=1
                bycity[code,r.city_key][key]+=1
                across[r.city_key][key]+=1; bymode[mode]['rows']+=1; bymode[mode]['city_exact']+=key==r.city_key
                bucket_cities.add(r.city_key); per_city[r.city_key]+=1
                pairs={'city':r.city_key,'number':r.number_candidate,'tail_a':r.tail_a,
                       'tail_b':r.tail_b,'tail_c':r.tail_c, 'city_hi16':r.city_key>>16,
                       'city_lo16':r.city_key&65535,'city_hi8':r.city_key>>8,
                       'city_lo8':r.city_key&255}
                for name,v in pairs.items():hypotheses[name]+=v==key
            if p!=end:raise ValueError('bucket extent')
            city_minmax.append((min(bucket_cities),max(bucket_cities)))
            if mode==2 and prev is not None:
                bymode[mode]["boundaries"]+=1
                bymode[mode]["greedy_1024_consistent_boundaries"]+=prev+per_city[min(bucket_cities)]>1024
            prev=n
            for bound, v in (("min",min(bucket_cities)),("max",max(bucket_cities))):
                bymode[mode][f"{bound}_buckets"]+=key==v
                bymode[mode][f"{bound}_rows"]+=n*(key==v)
            bymode[mode]["buckets"]+=1
            bymode[mode]["max_rows_in_bucket"]=max(bymode[mode]["max_rows_in_bucket"],n)
            bucket_stats['multi_city_buckets']+=len(bucket_cities)>1
        bucket_stats['categories_with_contiguous_zero_based_keys']+=keys==list(range(len(keys)))
        bucket_stats['categories_with_contiguous_one_based_keys']+=keys==list(range(1,len(keys)+1))
        bucket_stats['categories_with_monotonic_distinct_city_ranges']+=all(a[1]<b[0] for a,b in zip(city_minmax,city_minmax[1:]))
    if total!=audit['primary']['rows']: raise ValueError('row count')
    return dict(sha256=sha256(raw).hexdigest(), primary_rows=total,
                secondary_rows=audit['secondary']['rows'],
                secondary_grid_mismatches=audit['secondary']['key_mismatches'],
                secondary_unmatched=audit['secondary'].get('unmatched_primary_rows',0),
                primary_bins_with_multiple_keys_for_category_city=sum(len(c)>1 for c in bycity.values()),
                rows_in_multi_key_category_city=sum(sum(c.values()) for c in bycity.values() if len(c)>1),
                primary_rows_correct_if_majority_key_by_category_city=sum(max(c.values()) for c in bycity.values()),
                city_keys_mapping_to_multiple_buckets_across_categories=sum(len(c)>1 for c in across.values()),
                mode_table=bymode,bucket_stats=bucket_stats,mode_rows=modes,exact_primary_matches=hypotheses)
if __name__=='__main__':
    print(json.dumps({str(p.parent.parent.name):stats(p) for p in map(Path,sys.argv[1:])},indent=2))
