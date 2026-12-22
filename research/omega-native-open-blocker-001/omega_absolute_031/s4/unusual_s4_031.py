"""Independent exact incidence on quarantined parcels, reconstructed from S5 rather than walking S4."""
from collections import Counter,defaultdict
from pathlib import Path
import mmap
def mapped(p):
 with p.open('rb') as f:return mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
import sys,struct,json,hashlib,argparse
def audit(base,work):
 root=base/'research/omega-native-open-blocker-001/map_factory_001';sys.path.insert(0,str(root.resolve()))
 import heldout_uk as h
 out={}
 for p in sorted(work.glob('*.study.json')):
  q=json.loads(p.read_bytes());label=p.name.split('.')[0];member=work/(label+'.MP0');b=mapped(member);n=struct.unpack_from('<H',b,112)[0]
  pin=('73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e' if label=='EUZ' else json.loads((root/f'original_cd_{label[-4:]}.json').read_bytes())['mp0_sha256'])
  if hashlib.sha256(b).hexdigest()!=pin:raise ValueError('source pin')
  class Image:decode=h.Image.decode
  im=Image();im.mp=b;im.rows=list(h.CAT.iter_unpack(b[114:114+n*h.CAT.size]))
  items=q.get('withheld_parcels_and_reason',[]);counts=Counter();dist=Counter()
  for pi,why in items:
   raw=im.decode(pi);table=list(h.PAIR.iter_unpack(raw[:44]));start,slots=table[4]
   incidence=defaultdict(Counter);ends={}
   xy=h.coord(memoryview(raw)[table[0][0]:table[1][0]],table[0][1],False)
   for slot,f,_,_,_,u,v in h.parcel(im,pi,False):
    ends[slot]=(f,u,v)
    if not f&0x1000:incidence[u][(slot,0)]+=1
    if not f&0x2000:incidence[v][(slot,1)]+=1
   heads=sorted(incidence)
   for i,j in enumerate(heads):
    at=start+10*j;d=raw[at]&15;boundary=heads[i+1] if i+1<len(heads) else slots; span=(boundary-j)*10
    cnt=incidence[j];expected=sum(cnt.values());counts['s5_reconstructed_heads_in_held_parcels']+=1
    if d!=expected:counts['low_nibble_degree_disagrees_with_S5_incidence']+=1
    if not 1<=d<=8:counts['other_degree_withheld']+=1;continue
    off=4 if d>4 else 2
    if off+2*d>span:counts['not_enough_space_to_next_real_head']+=1;continue
    arms=struct.unpack_from('<'+'H'*d,raw,at+off);bits=raw[at+1] if d>4 else raw[at]>>4
    observed=Counter((s,(bits>>k)&1) for k,s in enumerate(arms))
    if d==8:
     counts['degree8_s5_observed']+=1
     counts['degree8_wide_layout_typed_exact']+=int(observed==cnt)
     counts['degree8_extent_exactly_two_slots']+=int(span==20)
     short=struct.unpack_from('<8H',raw,at+2)
     counts['degree8_alternative_offset2_typed_exact']+=int(Counter((s,(bits>>k)&1) for k,s in enumerate(short))==cnt)
    if observed!=cnt:
     counts['active_typed_incidence_disagreement']+=1
     a=Counter();c=Counter()
     for (s,side),n1 in observed.items():a[s]+=n1
     for (s,side),n1 in cnt.items():c[s]+=n1
     counts['same_slots_only_side_multiset_differs']+=int(a==c)
     counts['different_slots']+=int(a!=c)
     dist[f'header_deg_{d}_actual_{expected}']+=1
     for (slot,side),ct in (observed-cnt).items():
      counts['surplus_claims']+=ct
      if slot not in ends:counts['surplus_absent_edge']+=ct;continue
      f,u,v=ends[slot];s=(u,v)[side]
      if f&(4096<<side):counts['surplus_designated_foreign']+=ct
      elif s==j:counts['surplus_repeated_at_same_head']+=ct
      elif xy[s]==xy[j]:counts['surplus_other_head_same_xy']+=ct
      else:counts['surplus_other_head_different_xy']+=ct
     counts['missing_claims']+=sum((cnt-observed).values())
  out[label]=dict(pin=pin,withheld_parcels_analyzed=len(items),withheld_parcels_without_locators=q['held_parcels']-len(items),counts=counts,anomalous_degree_counts=dist)
 return dict(scope='Quarantined parcels only. Independent source S5 typed incidence determines which slots are actual heads, not a guessed S4 stride. A unique observed wide degree-8 mapping is contextual only; not a universal authoring rule and not included in certified arity 1..7 totals.',editions=out)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('work',type=Path);p.add_argument('out',type=Path);a=p.parse_args();a.out.write_text(json.dumps(audit(a.base,a.work),indent=2,sort_keys=True)+'\n')
