"""Untouched NavigationRem S7 read/zero-number chooser, detached from provider."""
import argparse
import importlib.util
import zlib
import json
from pathlib import Path
import struct
import sys

from author_s7 import digest, need, RD_PIN, NEW_GRAPH, TYPED_PIN, SCHEMA, canon, strict_json
from graph_scope import catalogue, READER_PIN
from s7_parcel_lab import install_decoded
from native_address import collect, decode, normalize, parcel, pin, table, vm_factory, MP0_SHA


def select(factory, node, out, stack, data, query):
    # 101EA56 enters after stock provider/allocator. Not a stock call to those
    # services: this is the already collected byte array, with caller output RAM.
    need(len(data) >= 52 and len(data)%52 == 0, "expected nonempty native collector output")
    result_tag = 0xFEC0FFEE
    def setup(v):
        v.put(out, struct.pack("<IIII", 0, 999999, 0, result_tag))
        v.put(stack+0x14, struct.pack("<II", node, len(data)//52))
        v.put(stack+0x50, struct.pack("<I", out+12))
    vm = factory()
    # For a miss stop before the common epilogue consumes a candidate index.
    cut = 0x101EB94 if query == 0 else 0x101EB82
    response, _ = vm.run(data, entry=0x101EA56, stop_at=cut, allowed=(0x101EA56,0x101EB92),
                         setup=setup, output_size=16, budget=64*len(data)+40,
                         abi=dict(r8=query,r11=out+8,r12=out+4,r13=out))
    valid, high, low, key = struct.unpack("<IIII",response)
    return dict(query=query, found=bool(valid), selected_key=f"0x{key:08x}" if key!=result_tag else None,
                upper=high, lower=low, steps=vm.steps)


def case(factory,node,out,stack,pno,rd,wire,negative_query=125):
    need(len(wire)%7==0 and bool(wire), "S7 extent")
    count = len(wire)//7
    ordered = [struct.unpack_from("<HBI",wire,i*7) for i in range(count)]
    targets = [(i,edge) for i,(edge,tag,owner) in enumerate(ordered) if owner==rd]
    need(0 < len(targets) <= 48 and all(tag==0 for _,tag,_ in ordered), "unsupported control")
    norms, steps = normalize(factory,node,out,7,wire,count)
    collected, (data, _) = collect(factory,node,out,stack,pno,rd,7,norms,wire,count)
    expected = [f"0x{(pno<<12)|edge:08x}" for _,edge in targets]
    need(len(data)==52*len(expected), "stock collector count")
    # Genuine decoder is run on every matching S7 row, not only the winner.
    decoded = [decode(factory,node,out,7,norms[i*8:(i+1)*8],wire[i*7:(i+1)*7])
               for i,_ in targets]
    zero = select(factory,node,out,stack,data,0)
    negative = select(factory,node,out,stack,data,negative_query)
    rev_buf = b"".join(data[i:i+52] for i in range(len(data)-52,-1,-52))
    reverse = select(factory,node,out,stack,rev_buf,0)
    absent = next(i for i in range(len(ordered)+1) if i not in {x[2] for x in ordered})
    rejected, (wrong, _) = collect(factory,node,out,stack,pno,absent,7,norms,wire,count)
    need(zero["found"] and zero["selected_key"]==expected[0]
         and reverse["found"] and reverse["selected_key"]==expected[-1],
         "native zero-number chooser differs")
    need(not negative["found"] and negative["selected_key"] is None and negative["lower"]==0
         and negative["upper"]==999999 and rejected["returned"]==0 and wrong==b"",
         "unexpected numeric or different-RD match")
    return dict(parcel=pno,RD=rd,wire_sha256=digest(wire),source_rows=count,matched_keys=expected,
                normalization_steps=steps,decoded_associations=len(decoded),
                native_decoder_steps=sum(d["steps"] for d in decoded),
                collected_sha256=collected["logical_row_sha256"],collector_steps=collected["steps"],
                zero_number=zero,reversed_collector_order=reverse,
                positive_number_miss=negative,wrong_rd_collector_returns=0)


def install_and_recover(graph_path, reader_path, wire, pno):
    stock = pin(graph_path,NEW_GRAPH)
    pin(reader_path,READER_PIN)
    spec = importlib.util.spec_from_file_location("s7_independent_reader",reader_path)
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    *_, at, size, length = catalogue(stock)[pno]
    chunk=stock[at:at+length]
    raw = chunk if length==size else zlib.decompress(chunk)
    need(len(raw)==size,"source parcel size")
    after, _, _ = install_decoded(raw,wire,reader.read,2976)
    got, n = table(after,7)
    need(n==len(wire)//7 and got==wire, "could not independently recover inserted S7 rows")
    return got, dict(before_bytes=len(raw),after_bytes=len(after),decoded_parcel_sha256=digest(after))


def street_across_parcels(f,node,out,stack,m,graph,reader):
    carrier, physical = {}, {}
    for item in m["parcels"]:
        wire=bytes.fromhex(item["wire_hex"])
        need(digest(wire)==item["wire_sha256"] and len(wire)==item["rows"]*7, "street source extent")
        rows=[r for i in range(0,len(wire),7) if (r:=wire[i:i+7])[3:]==(1106).to_bytes(4,"little")]
        if rows:
            pno=item["parcel"]
            physical[pno], receipt = install_and_recover(graph,reader,wire,pno)
            carrier[pno]=dict(receipt, street_rows=len(rows), all_s7_rows=item["rows"])
    need({p:d["street_rows"] for p,d in carrier.items()}=={19:34,40:14},"unsupported street revision")
    def collect_order(seq):
        acc=None
        for p in seq:
            w=physical[p]; n=len(w)//7
            norm,_=normalize(f,node,out,7,w,n)
            _,acc=collect(f,node,out,stack,p,1106,7,norm,w,n,initial=acc)
        need(acc is not None and len(acc[0])==48*52,"missing native associations")
        return acc[0]
    fr,rr=collect_order((19,40)),collect_order((40,19))
    need(fr==rr[14*52:]+rr[:14*52] and sum(struct.unpack_from("<I",fr,i)[0]==0x13018
         for i in range(0,len(fr),52))==1,"cross-parcel collector order or control missing")
    a,b=(select(f,node,out,stack,rows,0) for rows in (fr,rr))
    need(a["selected_key"]=="0x00013013" and b["selected_key"]=="0x00028015",
         "wrong first whole-street row")
    return dict(scope="both author parcels, caller-ordered, not a live spatial/provider search",
                author_order_19_40=a,reverse_parcels_40_19=b,decoded_parcels=carrier,rows={19:34,40:14},
                isolated_control_in_both_buffers="0x00013018")


def paired_control(f,node,out,stack,m,typed):
    need(digest(canon(typed))==TYPED_PIN, "wrong typed fixture for pair control")
    # Deterministic selection by physical keys, not guessed endpoint identity.
    candidates = []
    for _,owner,refs in typed["records"].values():
        if len(refs)==2 and refs[0][1]!=refs[1][1]:
            candidates.append((tuple((p,e) for _,p,e in refs),owner))
    by_parcel={p["parcel"]:bytes.fromhex(p["wire_hex"]) for p in m["parcels"]}
    def contains(w, target):
        return any(w[i:i+7]==target for i in range(0,len(w),7))
    for refs,owner in sorted(candidates):
        rows = tuple(struct.pack("<HBI",e,0,owner) for p,e in refs)
        if all(contains(by_parcel.get(p,b""),wanted)
               for (p,e),wanted in zip(refs,rows,strict=True)):
            break
    else:
        return None
    def in_order(seq):
        accum=None
        for (p,e),r in seq:
            norm,_=normalize(f,node,out,7,r,1)
            _,accum=collect(f,node,out,stack,p,owner,7,norm,r,1,initial=accum)
        return accum[0]
    ordered = tuple(zip(refs,rows,strict=True))
    original=in_order(ordered)
    reverse=in_order(reversed(ordered))
    keys=[f"0x{(p<<12)|e:08x}" for p,e in refs]
    need(len(original)==len(reverse)==104 and original[:52]==reverse[52:]
         and original[52:]==reverse[:52],"mutual physical copy disappeared")
    ca,cb=select(f,node,out,stack,original,0),select(f,node,out,stack,reverse,0)
    need([ca["selected_key"],cb["selected_key"]]==keys,"paired order not preserved")
    return dict(RD=owner,keys=keys,forward_choice=ca,reversed_choice=cb,
                scope="same source occurrence, distinct physical S5 keys; caller-selected traversal orders",
                output_rows_each_order=2)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for field in ("modules","vm","stock_mp0"):
        ap.add_argument(field,type=Path)
    ap.add_argument("--author",type=Path)
    ap.add_argument("--author-sha256")
    ap.add_argument("--graph",type=Path)
    ap.add_argument("--typed",type=Path)
    ap.add_argument("--reader",type=Path)
    a=ap.parse_args()
    f,node,out,stack=vm_factory(a.modules,a.vm)
    result=dict(scope="unchanged isolated S7 converter, reader, collector and chooser loop; no provider or destination",
                native_accepted=False,release="NO_GO")
    # New no-number control on a non-Delft original parcel; no original media written.
    stock=pin(a.stock_mp0,MP0_SHA)
    b,n=table(parcel(stock,0),7)
    need(n==575,"unexpected original parcel 0")
    result["original"] = case(f,node,out,stack,0,287008,b)
    if a.author:
        need(a.author_sha256 and a.graph and a.reader,"author replay requires exact manifest pin and graph/reader")
        m=json.loads(pin(a.author,a.author_sha256))
        need(m["schema"]==SCHEMA and m["graph_sha256"]==NEW_GRAPH and m["rd_sha256"]==RD_PIN
             and m["typed_manifest_sha256"]==TYPED_PIN and m["release"]=="NO_GO"
             and m["native_accepted"] is False and m["installable"] is False, "wrong author manifest")
        control=next(d for d in m["parcels"] if d["parcel"]==19)
        wire=bytes.fromhex(control["wire_hex"])
        need(len(wire)==7*control["rows"] and digest(wire)==control["wire_sha256"],"author row extent")
        exact=struct.pack("<HBI",24,0,1106)
        need(sum(wire[i:i+7]==exact for i in range(0,len(wire),7))==1,"Kosmichna row absent or repeated")
        result["author"] = case(f,node,out,stack,19,1106,wire)
        installed, result["author_pilot_decoded_parcel"] = install_and_recover(a.graph,a.reader,exact,19)
        result["author_segment_only"] = case(f,node,out,stack,19,1106,installed)
        need(result["author_segment_only"]["zero_number"]["selected_key"]=="0x00013018",
             "wrong isolated Kosmichna graph key")
        result["author_manifest_sha256"]=digest(a.author.read_bytes())
        result["whole_street"]=street_across_parcels(f,node,out,stack,m,a.graph,a.reader)
        if a.typed:
            result["paired_control"]=paired_control(f,node,out,stack,m,strict_json(a.typed.read_bytes()))
    print(json.dumps(result,sort_keys=True,indent=2))


if __name__=="__main__":
    main()

