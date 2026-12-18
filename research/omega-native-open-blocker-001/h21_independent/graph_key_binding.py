"""Read-only coordinate-pair comparison of two disabled H6 MP0 profiles.

Not a native reader, source-edge identity matcher, release validator or S8 writer.
Run: python graph_key_binding.py CITY_H6.zip GREATER_H6.zip
"""
import hashlib, json, struct, sys, zipfile, zlib
from collections import Counter, defaultdict

CITY_SHA="fb7cf48803bdf46e1b896495904842e889693e57408d590c742b90b4c0e2ac1d"
GREATER_SHA="b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c"

def load_mp0(path, sha):
    with open(path,"rb") as h:
        if hashlib.file_digest(h,"sha256").hexdigest()!=sha:
            raise ValueError("unexpected archive SHA-256")
    with zipfile.ZipFile(path) as z:
        manifest=json.loads(z.read("H6-MANIFEST.json"))
        if manifest["release"]!="NO_GO" or manifest["native_accepted"]:
            raise ValueError("expected disabled H6 profile")
        mp=manifest["resources"]["MP0"]
        data=z.read(mp["path"])
        if hashlib.sha256(data).hexdigest()!=mp["output_sha256"]:
            raise ValueError("MP0 hash mismatch")
    return data

def read_pairs_v2(data):
    if len(data)<114: raise ValueError("short MP0")
    n=struct.unpack_from("<H",data,112)[0]
    if n!=struct.unpack_from("<I",data,86)[0] or not n or 114+28*n>len(data):
        raise ValueError("catalog count")
    def coords(buf, count, signed_x):
        out=[]; i=0
        while i<len(buf):
            m,x,y=struct.unpack_from("<Hii",buf,i); i+=10
            out.append((x,y))
            for j in range(m):
                dx,dy=struct.unpack_from("<hh" if signed_x else "<Hh",buf,i);i+=4
                x+=dx;y+=dy;out.append((x,y))
        if i!=len(buf) or len(out)!=count: raise ValueError("coordinate extent")
        return out
    keys={}; pairs=defaultdict(list); cursor=114+28*n
    for ordinal in range(n):
        off,logical,stored=struct.unpack_from("<IHH",data,114+24*ordinal+16)
        if off!=cursor or not stored or off+stored>len(data):raise ValueError("parcel extent")
        cursor+=stored
        d=zlib.decompressobj(); raw=d.decompress(data[off:cursor],logical+1)
        if len(raw)!=logical or not d.eof or d.unused_data or d.unconsumed_tail:raise ValueError("stream extent")
        ix=list(struct.iter_unpack("<HH",raw[:44]))
        starts=[i[0] for i in ix];counts=[i[1] for i in ix]
        if starts[0]!=46 or sorted(starts)!=starts or starts[-1]+struct.unpack_from("<H",raw,44)[0]!=len(raw):
            raise ValueError("section extent")
        xy=coords(raw[starts[0]:starts[1]],counts[0],False)
        ext=coords(raw[starts[2]:starts[3]],counts[2],True)
        if starts[6]-starts[5]!=14*counts[5] or counts[5]>4096:raise ValueError("S5 extent")
        for j in range(counts[5]):
            a=starts[5]+14*j
            flags=struct.unpack_from("<H",raw,a)[0]
            p,q=struct.unpack_from("<HH",raw,a+6)
            first=(ext if flags&0x1000 else xy)[p]
            second=(ext if flags&0x2000 else xy)[q]
            ends=tuple(sorted((first,second)))
            key=ordinal<<12|j
            keys[key]=ends;pairs[ends].append(key)
    if cursor!=len(data):raise ValueError("MP0 EOF")
    return keys,pairs

def stats(c,cg,g,gg):
    common=set(c)&set(g); geom=set(cg)&set(gg)
    return {
        "city_physical":len(c),"greater_physical":len(g),
        "city_unique_endpoint_pairs":len(cg),"greater_unique_endpoint_pairs":len(gg),
        "city_pairs_missing_greater":len(set(cg)-set(gg)),
        "greater_new_endpoint_pairs":len(set(gg)-set(cg)),
        "common_physical_keys":len(common),
        "common_keys_equal_pairs":sum(c[k]==g[k] for k in common),
        "common_keys_different_pairs":sum(c[k]!=g[k] for k in common),
        "city_physical_keys_absent_greater":len(set(c)-set(g)),
        "city_keys_with_unchanged_pair":sum(g.get(k)==v for k,v in c.items()),
        "city_pairs_retaining_any_key":sum(bool(set(cg[e])&set(gg[e])) for e in geom),
        "city_pairs_with_multiple_physical_keys":sum(len(v)>1 for v in cg.values()),
        "greater_pairs_with_multiple_physical_keys":sum(len(v)>1 for v in gg.values()),
        "city_keys_with_multiple_target_candidates":sum(len(gg.get(v,[]))>1 for v in c.values()),
        "city_control_key":f"0x{0x28012:08X}",
        "greater_candidates_for_city_control":[f"0x{k:08X}" for k in gg[c[0x28012]]],
        "same_control_key_pair_equal":c[0x28012]==g[0x28012],
        "city_pair_multiplicity":dict(Counter(map(len,cg.values()))),
        "greater_pair_multiplicity":dict(Counter(map(len,gg.values())))
    }

def require_graph_binding(expected_sha, actual_sha):
    if expected_sha != actual_sha:
        raise ValueError("graph revision mismatch: rebuild dependent keys")
    return True

def main(city,greater):
    a,b=load_mp0(city,CITY_SHA),load_mp0(greater,GREATER_SHA)
    c,cg=read_pairs_v2(a); g,gg=read_pairs_v2(b)
    result=stats(c,cg,g,gg)
    h1,h2=hashlib.sha256(a).hexdigest(),hashlib.sha256(b).hexdigest()
    assert h1!=h2 and require_graph_binding(h1,h1)
    try:
        require_graph_binding(h1,h2)
    except ValueError:
        rejected=True
    else:
        rejected=False
    assert rejected
    assert c[0x28012]!=g[0x28012]
    assert gg[c[0x28012]]==[0x13018]
    assert result["city_pairs_missing_greater"]==0
    assert result["common_keys_equal_pairs"]+result["common_keys_different_pairs"]==result["common_physical_keys"]
    assert result["city_keys_with_multiple_target_candidates"]==2089
    return dict(scope="endpoint pair audit only; NO_GO",result=result,
                city_mp0_sha256=h1,greater_mp0_sha256=h2,
                same_revision_accepted=True,mixed_revision_rejected=rejected)

if __name__=="__main__":
    if not __debug__: raise RuntimeError("run without -O")
    print(json.dumps(main(*sys.argv[1:]),indent=2))
