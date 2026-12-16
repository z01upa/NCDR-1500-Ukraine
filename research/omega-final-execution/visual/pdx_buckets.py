"""Deterministic big-endian primary PDX writer; caller supplies per-category row counts.
No automatic partition, OEM output, native compatibility or CID claim."""
from struct import pack

def encode(r):
    def z(v):
        if type(v)!=bytes or b'\0' in v:raise ValueError('expected NUL-free bytes')
        return v+b'\0'
    return (z(r.name)+z(r.address)+pack('>II',r.number_candidate,r.city_key)+
            z(r.city)+z(r.phone)+pack('>iiIII',r.x,r.y,r.tail_a,r.tail_b,r.tail_c))

def build(categories):
    """Pass (mode, ordered rows, explicit contiguous bucket sizes) per category.
    Returns primary directory, logical stream and (count, relative directory byte offset)."""
    index=bytearray(); body=bytearray(); spans=[]
    for mode,rows,counts in categories:
        if mode not in (1,2):raise ValueError('unknown mode')
        if sum(counts)!=len(rows):raise ValueError('not exact partition')
        spans.append((len(counts),len(index)))
        start=0;last=-1
        for count in counts:
            if type(count)!=int or count<1:raise ValueError('invalid bucket size')
            part=rows[start:start+count];start+=count
            lo=min(r.city_key for r in part); hi=max(r.city_key for r in part)
            if lo<=last or mode==1 and hi!=lo:raise ValueError('overlap or mode')
            last=hi
            index+=pack('>III',lo,count,len(body))
            for r in part:body+=encode(r)
    return bytes(index),bytes(body),spans
