"""Unchanged detached ordinary search/decompression consumers on own lab bytes.

No provider, process privileges, installed media, SetDestination or accepted
maps. Path traversal and membership comparisons remain host-side.
"""
import argparse
import importlib
from pathlib import Path
import struct
import sys

from search_read_018 import need,sha,legacy
from unified_resources_018 import ROOT,compile_pack

NODE_PINS = {
    "native_search_nodes.py":"156b5d99cd2dd7aceeae27070a2b0281b0fbdb38f06a9837f8bbd85e160fb11f",
    "native_street_chain.py":"cec7969009a752a79c6a7bdc293b3b6f3bc4f3be1fe9e0c06cb1e36bf908c63f",
}


def controls(base17,base16,modules,road,wires,decoded,index):
    import pypcode
    import author_pack_017 as build
    need(sys.version_info[:2]==(3,12) and pypcode.__version__=="3.3.3" and not sys.flags.optimize,
         "require Python 3.12 and pinned PyPcode 3.3.3 without -O")
    path=base17/ROOT/"map_factory_003"
    for name,h in NODE_PINS.items():
        need(sha((path/name).read_bytes())==h,"unchanged historical native leaf harness required")
    sys.path.insert(0,str(path))
    node=importlib.import_module("native_search_nodes")
    need(Path(node.__file__).resolve().parent==path.resolve(),"unexpected native helper path")
    _,co,_,_,_,_=build.helpers(base16)
    for x in ("native_boundaries","bitstream","graph_scope"):
        co.load(base16,x)
    codec=co.load(base16,"author_bitstream")
    make,out,stack=co.stock_vm(base16,modules)
    logical={**decoded["logical"],**index.logical}
    counts={}
    # Only valid compressed pages from recomputing the exact reviewed authored
    # pack reach these leaves. Malformed-control bytes stay in host tests.
    for role,wire in sorted(wires.items()):
        if role=="RD":
            continue
        tag,pitch,size,span,lo,hi=struct.unpack_from("<4s5I",wire)
        need(tag==b"zip\1" and pitch==3072 and 94<=size<3072 and lo==24
             and hi==len(wire) and 0<span<size and lo+span==hi,
             "native entry is only defined for this authored one-compressed-page fixture")
        compressed=wire[lo:hi]
        output=[]
        def instance():
            v=make()
            orig=v.run
            def observed(data,**opt):
                ret=orig(data,**opt)
                if opt.get("entry")==0x10aceac:
                    n=struct.unpack("<I",v.read(0x16000014,4))[0]
                    need(0<=n<=len(ret[0]),"invalid detached native output length")
                    output.append(ret[0][:n])
                return ret
            v.run=observed
            return v
        proof=codec.unpack_zmember(instance,out,stack,compressed,size)
        data=b"".join(output)
        need(data==logical[role] and sha(data)==proof["output_sha256"],
             "unchanged native DEFLATE bytes disagree with host source")
        counts[role]=dict(logical_bytes=len(data),logical_sha256=sha(data),
                          compressed_sha256=sha(compressed),blocks=len(proof["blocks"]))
    leaf=node.NodeLeaves(base17,modules)
    ct=logical["CT"][94:]
    rt=logical["RT"][94:]
    cases=[]
    for j,(cid,_,offset) in enumerate(struct.iter_unpack("<I36sI",logical["CL"][94:])):
        city=index.source.cities[cid]
        k,steps=node.scan(ct,index.city_labels,city,leaf)
        need(j==k,"bounded native decoder gave a different CL row")
        lo,hi,n=struct.unpack_from("<III",rt,offset)
        words,rows,_=index.street_groups[j]
        need(hi-lo+1==len(words),"native target not the exact in-scope RT window")
        group=rt[offset+12:offset+12+14*n]
        for x in (*words,words[0]+b" X"):
            g,native_steps=node.scan(group,words,x,leaf)
            expected=index.find(city,x)
            got=() if g is None else ((rows[g],index.source.heads_by_rd[rows[g]]),)
            need(expected==got,"native decoder and independent host search mismatch")
            cases.append(dict(city=city.decode(),street=x.decode(),matched=bool(got),
                              rd=None if not got else got[0][0],native_checked_nodes=native_steps))
    withheld=index.receipt["cty_without_search_root"]
    for cid in withheld:
        p,native_steps=node.scan(ct,index.city_labels,index.source.cities[cid],leaf)
        need(p is None,"native decoder resolved a CTY-only city to false root")
        cases.append(dict(city=index.source.cities[cid].decode(),matched=False,native_checked_nodes=native_steps))
    return dict(schema="omega018-native-ordinary-search-leaves-v1",status="BLOCKER 001 / NO_GO",
                edition_sha256=road["edition_sha256"],revision_sha256=road["revision_sha256"],
                zip1=counts,cases=cases,leaf_calls=dict(leaf.stats),live_provider=False,
                live_native_search=False,scope="actual stock decompression/node conversion/exact byte compare only",
                iso_created=False,accepted_gates=[])


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for p in ("base17","base16","road-profile","modules"):
        ap.add_argument("--"+p,required=True,type=Path)
    a=ap.parse_args()
    sys.path[:0]=[str(a.base17/ROOT/"omega_absolute_017/resources"),
                  str(Path(__file__).resolve().parents[1]/"road")]
    from mp0_container_018 import open_profile
    road=open_profile(a.road_profile,base17=a.base17)
    wires,dec,q=compile_pack(a.base16,road)
    rr=controls(a.base17,a.base16,a.modules,road,wires,dec,q)
    sys.stdout.buffer.write(legacy().encode(rr))


if __name__=="__main__":
    main()
