"""Third competing primary/secondary hypothesis: local physical street administrative owner.
Pinned originals; sample independent of IL and PDX membership; all output aggregate."""
import argparse, collections, hashlib, json, struct, sys
from pathlib import Path
T=Path('research/omega-native-open-blocker-001')
def need(ok,s):
    if not ok:raise ValueError(s)
def run(repo,iso,code):
    for d in ('genesis_001','map_factory_004','omega_absolute_006','omega_absolute_012/resources'):
        sys.path.insert(0,str(repo/T/d))
    import regional_metadata as media, resource_coherence as cf, pdx_secondary_mf6 as pd,physical_witness as pw
    from s8_layout_012 import Parcel
    with iso.open('rb') as f:
        digest=hashlib.file_digest(f,'sha256').hexdigest();need(code in ('7184','7186','7187') and digest==media.ISOS[code],'unmatched edition')
        root=media.directory(f,media.ir(media.read(f,32768,2048)[156:190]));db=media.directory(f,root['DB'])
        def entry(role):
            hits=[e for n,e in db.items() if n.endswith('.'+role)];need(len(hits)==1,'ambiguous role');return hits[0]
        def role(name):
            v=media.read(f,*entry(name));return cf.zip1(v)[0] if v.startswith(b'zip\1') else v
        rd,cty,pdx=(role(n) for n in ('RD','CTY','PDX'));base,size=entry('MP0')
        hdr=media.read(f,base,114);need(rd[:84]==cty[:84]==pdx[:84] and hdr[48:64]==rd[48:64],'mixed edition')
        nc=struct.unpack_from('<I',cty,86)[0];nr=struct.unpack_from('<I',rd,86)[0]
        need(len(cty)==94+178*nc and all(struct.unpack_from('<I',cty,94+178*i)[0]==i for i in range(nc)) and len(rd)==94+60*nr,'city or road bounds')
        n=struct.unpack_from('<H',hdr,112)[0];desc=list(struct.iter_unpack('<4iIHH',media.read(f,base+114,24*n)))
        panels={j*n//min(n,384) for j in range(min(n,384))}
        marks={};bad=set()
        for p in panels:
            *_,off,raw,stored=desc[p];need(off+stored<=size,'MP0 span')
            v=Parcel.read(pw.decode_parcel(media.read(f,base+off,stored),raw)[1])
            for kind,w in ((7,7),(8,11),(9,13)):
                s=v.sections[kind]
                for pos in range(0,len(s),w):
                    e,flag,r=struct.unpack_from('<HBI',s,pos);k=p*4096+e
                    need(e<v.idx[5][1],'wrong physical edge')
                    if flag or (kind!=7 and s[pos+7]&15==15):bad.add(k);continue
                    need(r<nr,'road out of range');c=struct.unpack_from('<I',rd,94+60*r)[0];need(c<nc,'city out of range')
                    marks.setdefault(k,set()).add(c)
        ct=collections.Counter()
        for cat in pd.original_categories(pdx):
            secondary={r.wire for _,rs in cat.secondary for r in rs}
            groups=collections.defaultdict(dict)
            for r in cat.primary:
                k=struct.unpack_from('>I',r.wire,len(r.wire)-12)[0]
                if k>>12 not in panels:continue
                need(r.city<nc,'PDX city outside CTY')
                groups[(k,r.without_city)].setdefault(r.city,set()).add(r.wire in secondary)
            for (k,_),cs in groups.items():
                if len(cs)<2:continue
                choice=[c for c,states in cs.items() if True in states];ct['projected_MULTI_CITY_POI_groups']+=1
                if len(choice)!=1:ct['hold_nonunique_chosen']+=1;continue
                if k in bad or len(marks.get(k,()))!=1:ct['hold_no_unique_fully_qualified_rd_city']+=1;continue
                city=next(iter(marks[k]))
                if city not in cs:ct['rd_city_not_in_candidate_aliases']+=1;continue
                ct['prediction_tested']+=1;ct['matches' if city==choice[0] else 'counterexamples']+=1
        need(ct['prediction_tested']>0,'no eligible held-out groups')
        return {'edition':code,'sha256':digest,'sampled_parcels':len(panels),'results':dict(ct)}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('repo',type=Path);p.add_argument('iso',type=Path);p.add_argument('code');a=p.parse_args();print(json.dumps(run(a.repo,a.iso,a.code),indent=2))
