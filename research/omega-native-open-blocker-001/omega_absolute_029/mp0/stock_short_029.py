"""Test just the eight known stock same-XY links: are they straight or shaped?
Read only ordinary map geometry. No proprietary coordinates or bytes exported."""
from pathlib import Path
import argparse,collections,hashlib,json,struct,subprocess,sys,tempfile,zipfile
from dated_mp0_029 import D,need,fp
def run(base,work):
    base=Path(base).resolve();sys.path.insert(0,str(base/D/'map_factory_001'))
    import heldout_uk as h
    for nm,pin in [('EUZ.z01','746e63765f9b16132a49c250e32a8b0d7f59b11a30b570ac699eb6a02433c03a'),('EUZ.zip','81c8614b554f1bd140d81e0d10f1da2d5d27c271348775126e95846f57a61c24')]:
        need(fp(base/nm)==pin,'offline source pin')
    with tempfile.TemporaryDirectory(dir=work) as t:
        merged=Path(t)/'merged.zip'
        subprocess.run(['zip','-q','-s','0',str(base/'EUZ.zip'),'--out',str(merged)],check=True)
        with zipfile.ZipFile(merged) as ar:
            need(ar.namelist()==['EUZ.MP0'],'source members');data=ar.read('EUZ.MP0')
    pin=hashlib.sha256(data).hexdigest();need(pin=='73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e','wrong licensed map')
    n=struct.unpack_from('<I',data,86)[0];need(n==2956 and n==struct.unpack_from('<H',data,112)[0],'ordinary catalogue')
    # Pinned offline member, not an ISO or live provider; no executable content.
    class Member:
        decode=h.Image.decode
    image=Member();image.mp=data;image.rows=list(h.CAT.iter_unpack(data[114:114+n*h.CAT.size]))
    old=json.loads((base/'research/omega-megapolis/transport/STOCK_COINCIDENT_EDGES.json').read_bytes());tally=collections.Counter();interiors=[];words=[]
    compact1=collections.Counter();compactorder=collections.Counter()
    for p in range(n):
        raw=image.decode(p); tab=list(h.PAIR.iter_unpack(raw[:44])); begin,nn=tab[4]; idx=0
        while idx<nn:
            at=begin+10*idx;deg=raw[at]&15;need(1<=deg<=7,'unexpected S4 arity');first=4 if deg>4 else 2
            arms=struct.unpack_from('<'+'H'*deg,raw,at+first);compactorder[str(deg)+'_'+('ascending' if tuple(sorted(arms))==arms else 'not_ascending')]+=1
            if deg==1:
                compact1['slots']+=1;compact1['nonzero_reserved_byte_1']+=int(raw[at+1]!=0);compact1['nonzero_unoccupied_tails']+=int(any(raw[at+4:at+10]));compact1['noncanonical_side_nibble']+=int((raw[at]>>4)>1)
            idx+=1+(deg>4)
        for e,f,_,word,line,u,v in h.parcel(image,p):
            if f&0x3000 or u==v or line[0]!=line[-1]:continue
            count=len(line)-2
            tally['all_local_same_xy_distinct_keys']+=1;tally['flagged_s10']+=int(bool(f&0x8000));tally['has_interior_away_from_endpoint']+=int(any(a!=line[0] for a in line[1:-1]))
            tally['straight_no_interior']+=int(count==0);interiors.append(count);words.append(word)
    need(tally['all_local_same_xy_distinct_keys']==old['counts']['different_local_keys_equal_xy'] and min(words)==old['length_buckets']['min'] and max(words)==old['length_buckets']['max'],'previous ordinary census mismatch')
    return dict(physical_member_sha256=pin,counts=dict(tally),degree_one_control=dict(compact1),s4_slot_order_by_arity=dict(compactorder),min_interior_vertices=min(interiors),max_interior_vertices=max(interiors),stored_word_range=[min(words),max(words)],scope='Targeted offline classification only. No source geometry, proprietary payload, or native execution reported; shaped loops do not justify manufacturing interiors/lengths for straight collapsed segments.',new_current_geometry_S5=0)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('base');p.add_argument('work');a=p.parse_args();print(json.dumps(run(a.base,a.work),sort_keys=True,indent=2))
