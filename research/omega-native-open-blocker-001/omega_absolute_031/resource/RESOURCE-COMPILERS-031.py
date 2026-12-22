"""Ordinary field writers, not a generator of completed media or of membership.
All inputs are explicit reviewed decisions. No default selector/hint or inferred target.
Use compiled bytearrays only for private LAB verification. No driveable output."""
from struct import pack
def must(x,msg):
    if not x:raise ValueError(msg)
def iof_table(owners):
    """Compile only the physical IOF owner table from complete explicit IL row sizes
    or exact input hint. No original region identity or resource header is generated."""
    offset=94;out=bytearray()
    for method,content in owners:
        if method=='implicit-reviewed':
            must(type(content)==int and 0<=content<16384,'implicit mode requires an independently reviewed hint')
            out.extend(pack('<IH',0,32768|content));continue
        must(method=='explicit-reviewed' and isinstance(content,(list,tuple)) and 2<=len(content)<16384,'unreviewed owner or incomplete list')
        must(all(type(x)==int and 13<=x<=57 for x in content),'unsupported reviewed IL row extent')
        must(offset<2**32 and offset+sum(content)<2**32,'physical extent')
        out.extend(pack('<IH',offset,len(content)));offset+=sum(content)
    return bytes(out),offset
def pdx_table(categories):
    """Compile the ordinary physical secondary spatial directory for reviewed ordered
    row membership and explicit per-category bucket keys. Inputs exclude original IDs/header."""
    off=0;wire=bytearray()
    for rows in categories:
        prev=-1
        for key,lengths in rows:
            must(type(key)==int and prev<key<2**32,'duplicate/unsorted bucket in category')
            must(isinstance(lengths,(list,tuple)) and lengths and all(type(x)==int and x>=32 for x in lengths),'unreviewed or empty bucket')
            must(len(lengths)<2**32 and off+sum(lengths)<2**32,'physical extent')
            wire.extend(pack('>III',key,len(lengths),off));off+=sum(lengths);prev=key
    return bytes(wire),off
def semantic_selection(actual,expected):
    """Reject a well-framed but differently selected catalogue or directed target."""
    if actual!=expected:raise ValueError('selection differs from independent explicit observation')
    return True
