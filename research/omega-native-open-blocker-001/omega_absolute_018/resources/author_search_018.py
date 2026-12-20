"""Generate actual disabled CT, CL, RT and RL physical ZIP1 roles for Road018.

Admit only primary RD municipal ownership witnessed in the exact RD table and
in named S7 on this road edition. Other CTY IDs remain valid for PDX contexts
without creating fake CL→RT roots. Search labels are authored ASCII, not a
claim about OEM collation or inferring search aliases from original media.
"""
from collections import defaultdict
import struct
import zlib

from search_read_018 import need, sources

# Record shape chosen from pinned ordinary RT/CT controls; the reader
# decodes its own offsets and does not import these writer declarations.
CAP, HEADER, STEP = 1 << 20, 94, 3072
NODE = struct.Struct("<BIBII")

KIND = dict(CT=20,CL=19,RT=22,RL=21)


def wrap_zip1(raw):
    """Ordinary ZIP1 page directory; use the stored branch if not smaller."""
    need(type(raw) is bytes and HEADER <= len(raw) <= CAP, "outside authored ZIP1 input limit")
    pieces = []
    offsets = []
    for offset in range(0,len(raw),STEP):
        page = raw[offset:offset+STEP]
        packed = zlib.compress(page,level=9)
        pieces.append(packed if len(packed)<len(page) else page)
    pos = 16+4*(len(pieces)+1)
    for page in pieces:
        offsets.append(pos)
        pos += len(page)
    offsets.append(pos)
    return (struct.pack("<4sIII",b"zip\x01",STEP,len(raw),max(map(len,pieces)))+
            struct.pack(f"<{len(offsets)}I",*offsets)+b"".join(pieces))


def subtree(words):
    need(words and list(words)==sorted(set(words)), "duplicate or missing search labels")
    rows = [None]
    def emit(where,tag,lo,hi,depth):
        groups = []
        # A root always has a child, matching the supported singleton form.
        # An interior singleton may terminate early and has its full RL label.
        if hi-lo>1 or depth==0:
            for i in range(lo,hi):
                b = (words[i]+b"\0")[depth]
                if groups and groups[-1][0]==b:
                    groups[-1]=(b,groups[-1][1],i+1)
                else:
                    groups.append((b,i,i+1))
        first = len(rows) if groups else 0
        rows[where]=NODE.pack(tag,first,len(groups),lo,hi-lo)
        rows.extend([None]*len(groups))
        for j,(b,a,z) in enumerate(groups):
            emit(first+j,b,a,z,depth+1)
    emit(0,42,0,len(words),0)
    return b"".join(rows),len(rows)


def header(prefix,role,n,body):
    return prefix+struct.pack("<HII",KIND[role],n,HEADER+len(body))+body


def compile_search(road, logical_rd, logical_cty, logical_typ=None):
    """Return genuine physical ZIP1 bytes for four named roles, not a new ISO."""
    inp=sources(road,logical_rd,logical_cty,logical_typ)
    groups=defaultdict(list)
    for i,(cid,label) in enumerate(zip(inp.city_of_rd,inp.names,strict=True)):
        groups[cid].append((label,i))
    ordered=tuple(sorted(groups,key=inp.cities.__getitem__))
    city_labels=tuple(inp.cities[c] for c in ordered)
    need(all(0<len(s)<=36 for s in city_labels), "held city label outside proven CL width")
    ct,nc=subtree(city_labels)
    cl,rt,rl=bytearray(),bytearray(),bytearray()
    start=0
    for c in ordered:
        cl.extend(struct.pack("<I36sI",c,inp.cities[c],len(rt)))
        names=sorted(groups[c])
        trie,n=subtree(tuple(lbl for lbl,_ in names))
        rt.extend(struct.pack("<III",start,start+len(names)-1,n)+trie)
        for lbl,i in names:
            rl.extend(struct.pack("<I3x46s8x",i,lbl))
        start+=len(names)
    return {r:wrap_zip1(header(inp.common,r,n,b)) for r,n,b in
            (("CT",nc,ct),("CL",len(ordered),cl),("RT",0,rt),("RL",start,rl))}
