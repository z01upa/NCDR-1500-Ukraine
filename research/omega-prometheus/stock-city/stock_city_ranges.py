"""Aggregate read-only audit of the stock CT/CL/RT/RL ranges; no raw names."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from src.readers.ncdx_container import read_index, iter_decoded_blocks

def get(path, all_bytes=False):
    with path.open('rb') as s:
        inc=read_index(s,max_file_bytes=120<<20,max_logical_bytes=256<<20)
        if all_bytes:
            raw=b''.join(data for _,data in iter_decoded_blocks(s,inc))
        else:
            _,raw=next(iter_decoded_blocks(s,inc))
    if len(raw)<94 or raw[:16].rstrip(b'\0')!=b'SIEMENS':
        raise ValueError("unexpected stock logical header")
    kind,count,size=struct.unpack_from('<HII',raw,84)
    if size!=inc.logical_size_bytes:
        raise ValueError("logical size mismatch")
    with path.open('rb') as s:
        h=hashlib.sha256()
        for block in iter(lambda:s.read(1<<20),b''):h.update(block)
    return raw, (kind,count,size), h.hexdigest()

def audit(directory, stem):
    d={}; selected={}
    for ext,kind,stride in (('CT',20,14),('CL',19,44),('RT',22,None),('RL',21,61)):
        raw, (k,n,size), digest=get(directory/(stem+'.'+ext),ext in ('CL','RT'))
        if k!=kind or stride is not None and size!=94+n*stride:
            raise ValueError("unexpected kind or stride of "+ext)
        d[ext]={'kind':k,'count':n,'logical_bytes':size,'sha256':digest}
        if ext in ('CL','RT'):
            selected[ext]=raw
    cl,rt=selected['CL'],selected['RT']
    ordinal_coincidences=0
    pointers=[]
    for idx in range(d['CL']['count']):
        off=94+44*idx
        ordinal_coincidences+=struct.unpack_from('<I',cl,off)[0]==idx
        pointers.append(struct.unpack_from('<I',cl,off+40)[0])
    aa=sorted(set(pointers))
    if not aa or aa[0]!=0 or aa[-1]+94+12>len(rt):
        raise ValueError("bad CL pointer extent")
    parsed=[struct.unpack_from('<III',rt,94+i) for i in aa]
    gaps=[b-a for a,b in zip(aa,aa[1:]+[len(rt)-94])]
    in_rl=[start<=end<d['RL']['count'] for start,end,_ in parsed]
    fits=[gap==12+14*rows for gap,(_,_,rows) in zip(gaps,parsed)]
    nonzero=[rows!=0 for _,_,rows in parsed]
    overlaps=sum(a[1]>=b[0] for a,b in zip(sorted(parsed),sorted(parsed)[1:]))
    d['links']={'cl_pointer_rows':len(pointers),'cl_distinct_rt_pointers':len(aa),'cl_disk_plus0_equal_to_row_ordinal':ordinal_coincidences,
                'cl_zero_pointer_rows':pointers.count(0),'rt_distinct_pointers_with_in_bounds_rl_ranges':sum(in_rl),
                'rt_distinct_sizes_matching_next_pointer_or_eof':sum(fits),
                'rt_nonempty_trie_count':sum(nonzero),'rt_rl_sorted_range_overlap_pairs':overlaps,
                'rt_sum_of_inclusive_ranges':sum((end-start+1) for (start,end,_),valid in zip(parsed,in_rl) if valid)}
    return d

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('root',type=Path)
    root=p.parse_args().root
    print(json.dumps({"scope":"STOCK_TABLE_RANGES_NOT_NATIVE_ADDRESS_ACCEPTANCE",
        "sets":{key:audit(root/folder/'DB',stem) for key,folder,stem in [
            ("SW","SW","EUZ"),("Italy","OPEL NCDx Italia 2010-2011","IZ"),
            ("Scandinavia","OPEL NCDx Scandinavia 2010-2011","SCZ")]}},sort_keys=True,indent=2))
