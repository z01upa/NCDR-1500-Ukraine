"""Read-only differential for explicit IL road-label witnesses at parcel boundaries."""
from collections import Counter, defaultdict
import hashlib,json,struct as s,sys
from pathlib import Path
from il_heads import logical,heads,parts,inflate
from join import lists,endpoints
from tools.NCDR224_INDEPENDENT_VERIFIER import s0

def swap_selectors(w):
    return (w & ~15) | (w & 3) << 2 | (w >> 2) & 3

def links_at_boundary(pairs, unique, counts):
    added=defaultdict(set)
    for (a,b), (forward,reverse) in pairs.items():
        # A reciprocal exact-length pair and uniquely identified S4 points,
        # never an XY-only merge, never a vote among ambiguous parallel copies.
        if len(forward)!=1 or len(reverse)!=1 or unique.get(a) is None or unique.get(b) is None:
            counts['excluded_boundary_groups']+=1
            continue
        (ia,la,wa,*aa),(ib,lb,wb,*bb)=forward[0],reverse[0]
        if wa!=wb or ia!=unique[a] or ib!=unique[b] or ia//4096==ib//4096:
            counts['excluded_boundary_groups']+=1
            continue
        counts['reciprocal_pairs']+=1
        counts['reciprocal_pairs_both_labelled']+=bool(la and lb)
        counts['reciprocal_pairs_shared_label']+=bool(la&lb)
        if aa and bb:
            (ma,pa),(mb,pb)=aa[0],bb[0]
            for k in la&lb:
                x,y=pa[k],pb[k]
                counts['common_label_word_sets']+=1
                counts['common_label_reversed_storage']+=ma==mb
                counts['common_label_exact_wordset']+=x==y
                counts['common_label_swapped_wordset']+={swap_selectors(w) for w in x}==y
                counts['common_label_orientation_adjusted_selector_match']+=(x if ma!=mb else {swap_selectors(w) for w in x})==y
        if lb:added[ia].update(lb)
        if la:added[ib].update(la)
    return added

def classify(input_il, local, added):
    out=Counter()
    for owner,target,key in input_il:
        ll=local.get(key,())
        al=added.get(key,())
        a,b=owner in ll,target in ll
        aa,bb=a or owner in al,b or target in al
        out['total']+=1
        if a and b:
            out['both_local']+=1
            out['both_local_boundary_duplicate']+=owner in al or target in al
        elif aa and bb:out['both_recovered_one' if a or b else 'both_recovered_two']+=1
        elif aa or bb:out['only_one_combined']+=1
        else:out['neither_combined']+=1
        shifted=local.get(key+1,set())|added.get(key+1,set())
        out['shifted_combined_both']+=owner in shifted and target in shifted
    return out

def run(dp):
    def one(ext):
        [p]=dp.glob('*.'+ext);return p
    mp,rd,iof,il=[one(ext) for ext in ('MP0','RD','IOF','IL')]
    rdbytes=rd.read_bytes()
    nrd=s.unpack_from('<I',rdbytes,86)[0]
    if len(rdbytes)!=94+60*nrd:raise ValueError('RD extent')
    substrate=list(lists(logical(iof),logical(il),nrd))
    wanted={k for _,_,k in substrate}
    wanted|={k+1 for k in wanted}
    raw=mp.read_bytes()
    _,r,_,z=parts(raw)
    unique={}
    local={}
    pairs=defaultdict(lambda:([],[]))
    counts=Counter()
    for p,(row,zipped) in enumerate(zip(r,z,strict=True)):
        d=inflate(zipped,row[5])
        o,n=zip(*(s.unpack_from('<HH',d,4*j) for j in range(11)))
        h,labels=endpoints(d,nrd,counts)
        if n[0]!=len(h):raise ValueError('S0/S4 correspondence')
        xy,_=s0(d[o[0]:o[1]],n[0])
        foreign,_=s0(d[o[2]:o[3]],n[2],True)
        for i,v in enumerate(h):
            if v:
                key=p*4096+i
                if xy[i] in unique:unique[xy[i]]=None
                else:unique[xy[i]]=key
                if key in wanted and i in labels:local[key]=labels[i]
        edge_labels=defaultdict(lambda:defaultdict(set))
        for edge,_,k,w in s.iter_unpack('<HBII',d[o[8]:o[9]]):
            flags=s.unpack_from('<H',d,o[5]+14*edge)[0]
            if flags&0x3000 in (0x1000,0x2000):edge_labels[edge][k].add(w)
        for i in range(n[5]):
            off=o[5]+14*i
            mask=s.unpack_from('<H',d,off)[0]&0x3000
            if mask not in (0x1000,0x2000):continue
            a,b,w=s.unpack_from('<HHI',d,off+6)
            if mask==0x1000:a,b=b,a
            if not h[a] or b>=len(foreign):raise ValueError('foreign domain')
            x,y=xy[a],foreign[b]
            if x==y:continue
            payload=edge_labels.get(i,{})
            pairs[tuple(sorted((x,y)))][int(x>y)].append((p*4096+a,set(payload),w,(mask,payload)))
    added=links_at_boundary(pairs,unique,counts)
    counts.update(classify(substrate,local,added))
    return dict(region=mp.stem,sha256={p.suffix:hashlib.sha256(p.read_bytes()).hexdigest() for p in (mp,rd,iof,il)},
                scope='STOCK_STRUCTURAL_RECIPROCITY_NOT_ADDRESS_ACCEPTANCE',counts=dict(counts))
if __name__=='__main__':print(json.dumps([run(Path(p)) for p in sys.argv[1:]],indent=2))
