"""Paired-design controls on identical catalogue bounds across regional stock editions and EUZ.
Seeks *discriminating* shared geometry in changed pages. Never treats copied pages as independent examples.
"""
from pathlib import Path
import argparse,collections,hashlib,mmap,struct,sys
from s5_corpus_031 import D,pins,check,dump,U16
def image(base,p):
    sys.path.insert(0,str(base/D/'map_factory_001'));import heldout_uk as h
    class I:decode=h.Image.decode
    i=I()
    with p.open('rb') as f: i.mp=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
    i.label=pins(base)[hashlib.sha256(i.mp).hexdigest()]
    ns=U16.unpack_from(i.mp,112)[0];i.rows=list(h.CAT.iter_unpack(i.mp[114:114+24*ns]))
    return h,i
def records(h,i,k):
    raw=i.decode(k);t=list(h.PAIR.iter_unpack(raw[:44]));head=memoryview(raw)[t[4][0]:t[5][0]]
    groups=collections.defaultdict(list)
    for e,f,op,lang,path,u,v in h.parcel(i,k,checking=True):
        a,b=((f>>12)&1),((f>>13)&1)
        groups[path].append((e,f,op,lang,u,v,-1 if a else head[10*u]&15,-1 if b else head[10*v]&15))
    return groups
def compare(base,l,r):
    h,a=image(base,l);_,b=image(base,r);ka=collections.defaultdict(list);kb=collections.defaultdict(list)
    for x,di in ((a,ka),(b,kb)):
        for k,row in enumerate(x.rows):di[tuple(row[:4])].append(k)
    gr=collections.Counter();selected=[]
    boxes=sorted(ka.keys()&kb.keys(),key=lambda t:hashlib.sha256(struct.pack('<4i',*t)).digest())
    for box in boxes:
        if len(ka[box])!=1 or len(kb[box])!=1:gr['ambiguous_identical_bounds']+=1;continue
        ia=ka[box][0];ib=kb[box][0]
        if a.decode(ia)==b.decode(ib):gr['identical_decoded_pages_not_independent']+=1;continue
        gr['different_decoded_pages_same_bbox']+=1
        if len(selected)<32:selected.append((ia,ib))
    c=collections.Counter()
    for i,j in selected:
        x=records(h,a,i);y=records(h,b,j);s=x.keys()&y.keys()
        c['unique_ordered_geometries_left']+=len(x);c['unique_ordered_geometries_right']+=len(y)
        c['shapes_in_both']+=len(s)
        for path in s:
            if len(x[path])!=1 or len(y[path])!=1:c['ambiguous_same_shape_excluded']+=1;continue
            u,v=x[path][0],y[path][0]
            c['unique_full_shape_pair']+=1
            c['same_S5_slot']+=u[0]==v[0]
            c['different_S5_slot']+=u[0]!=v[0]
            c['same_shape_different_stored_metric']+=u[3]!=v[3]
            c['locality_changes']+=(u[1]&0x3000)!=(v[1]&0x3000)
            chg=((u[1]&0x4fff,u[2])!=(v[1]&0x4fff,v[2]))
            c['same_geometry_different_unassigned_prefix']+=chg
            if (u[1]&0x3000,u[3],u[6:])==(v[1]&0x3000,v[3],v[6:]):
                c['same_shape_locality_length_node_degrees']+=1
                c['same_shape_locality_length_node_degrees_different_unassigned_prefix']+=chg
                c['same_shape_locality_length_node_degrees_different_slots']+=(u[0],u[4],u[5])!=(v[0],v[4],v[5])
                if (u[0],u[4],u[5])==(v[0],v[4],v[5]):
                    c['same_values_and_all_three_slots']+=1
                    c['same_values_and_all_three_slots_but_different_unassigned_prefix']+=chg
                if chg: c['difference_in_unmapped_first_word_bits']+=(u[1]&0x4fff)!=(v[1]&0x4fff);c['difference_in_unmapped_following_four_bytes']+=u[2]!=v[2]
    a.mp.close();b.mp.close()
    return {'pair':[a.label,b.label],'comparable_bboxes':len(boxes),**dict(gr),'different_pages_compared':len(selected),'matched':dict(c)}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('training',type=Path);p.add_argument('other',type=Path);p.add_argument('out',type=Path);q=p.parse_args();dump(q.out,compare(q.base,q.training,q.other))
