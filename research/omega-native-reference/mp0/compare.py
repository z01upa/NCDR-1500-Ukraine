"""Aggregate-only structural profile of a legal stock MP0 and pinned lab MP0."""
import argparse,hashlib,json,collections,struct
from pathlib import Path
from ncdr_mac.native_container import parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read
LAB='947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2'
def profile(path,expected=None):
    data=path if isinstance(path,bytes) else path.read_bytes(); digest=hashlib.sha256(data).hexdigest()
    if expected and expected!=digest:raise ValueError('wrong revision')
    _,rows,_,streams=parts(data)
    sections=collections.Counter();fail=collections.Counter();d=collections.Counter()
    degree=collections.Counter()
    for r,z in zip(rows,streams,strict=True):
        try:raw=inflate(z,r[5])
        except ValueError as e:fail['inflate: '+str(e)]+=1;continue
        if len(raw)>=46:
            o=[struct.unpack_from('<H',raw,4*i)[0] for i in range(11)]+[len(raw)]
            if o[0]==46 and list(sorted(o))==o:
                for i,(a,b) in enumerate(zip(o,o[1:])):
                    sections[str(i)]+=a<b
            else:d['invalid_directory']+=1
        else:d['short_directory']+=1
        try:g=read(raw)
        except ValueError as e:fail['structural read: '+str(e)]+=1;continue
        d['decoded_parcels']+=1
        coords=g['coordinates'];nodes=g['nodes'];counts=collections.Counter(coords[h] for h in nodes)
        d['coincident_heads']+=sum(v for v in counts.values() if v>1)
        d['foreign_alias_xy']+=sum(x in counts for x in g['secondary'])
        d['duplicate_foreign_xy_slots']+=len(g['secondary'])-len(set(g['secondary']))
        for n in nodes.values():degree[len(n['refs'])]+=1
        for e in g['edges']:
            d['edges']+=1
            (f,a),(k,b)=e['ends']
            word=e['length_word']
            d['zero_words']+=word==0
            d['unit_words']+=word==1
            d['foreign_edges']+=f or k
            d['equal_xy_local_edges']+=not f and not k and coords[a]==coords[b]
            d['equal_xy_local_positive_word']+=not f and not k and coords[a]==coords[b] and word>0
    return dict(sha256=digest,bytes=len(data),parcels=len(rows),packed_max=max(r[6] for r in rows),
        unpacked_max=max(r[5] for r in rows),section_nonempty=sections,metrics=d,degree_histogram=degree,read_failures=fail)
if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('stock',type=Path,nargs='?');a.add_argument('lab',type=Path)
    p=a.parse_args()
    print(json.dumps(dict(lab=profile(p.lab,LAB),stock=profile(p.stock) if p.stock else None,
        acceptance='NO_GO; structure does not prove DB registration, transport or native rendering'),indent=2))
