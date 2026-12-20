"""Aggregate read-only search schema control on exact owned BeNeLux original.

Whole media and individual resources must match the prior reviewed dual-reader
receipt. No original text, addresses, ordinates, keys, origin headers, or bytes
written by this tool. Not an OEM runtime or ZONE.CFG writer.
"""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import stat
import struct
import zlib
import os

TREE="research/omega-native-open-blocker-001"
PLAN_SHA="547528c95e64c20dfa476c67885ebeb052ff5c127974854b9d1712dbf58a18e3"
PROVIDER_SHA="6e8e077f41cb66bab576262031198b43c71558183791c915a6ab9ff113357c30"
ROLES=("CTY","CT","CL","RT","RL","RD","ZONE.CFG")
FRAME=94


def need(ok,reason):
    if not ok:
        raise ValueError(reason)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def pinned(base17,source):
    p=base17/TREE/"omega_absolute_017/provider"/source
    s=p.read_bytes()
    need(sha(s)==(PROVIDER_SHA if source.endswith(".py") else PLAN_SHA),"base17 source pin")
    if source.endswith(".json"):
        return json.loads(s)["media"]
    m=importlib.util.module_from_spec(importlib.util.spec_from_file_location("provider_ro18",p))
    exec(compile(s,str(p),"exec"),vars(m))
    return m


def deflate(raw):
    stride,size,peak=struct.unpack_from("<III",raw,4)
    need(stride==3072 and 94<=size<=90_000_000 and raw[:4]==b"zip\x01", "original ZIP1 framing")
    blocks=(size+stride-1)//stride
    idx=struct.unpack_from(f"<{blocks+1}I",raw,16)
    need(idx[0]==16+4*(blocks+1) and idx[-1]==len(raw),"original ZIP1 directory")
    need(peak==max(b-a for a,b in zip(idx,idx[1:])),"original ZIP1 max extent")
    logical=bytearray()
    for i,(a,b) in enumerate(zip(idx,idx[1:])):
        need(0<a<b<=len(raw),"original ZIP1 page order")
        extent=min(stride,size-i*stride)
        page=raw[a:b]
        if b-a!=extent:
            d=zlib.decompressobj()
            page=d.decompress(page,extent+1)
            need(d.eof and not d.unused_data and not d.unconsumed_tail,
                 "original ZIP1 trailing data")
        need(len(page)==extent,"original ZIP1 page extent")
        logical.extend(page)
    return logical, blocks


def size(doc,role,kind,stride):
    k,n,ext=struct.unpack_from("<HII",doc,84)
    need(k==kind and ext==len(doc) and ((n==0 and role=="RT") if stride is None
        else len(doc)-FRAME==n*stride),"original logical extent for "+role)
    return n


def observations(repo,iso):
    plan=pinned(repo,"PROVIDER-SOURCE-PLAN-017.json")
    provider=pinned(repo,"provider_sources_017.py")
    r=provider.predecessor(repo,"omega_absolute_015/integration/source_handoff_015.py","search_iso_018")
    docs,physical={},{}
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
    with os.fdopen(os.open(iso,flags),"rb",buffering=0) as f:
        initial=os.fstat(f.fileno())
        need(stat.S_ISREG(initial.st_mode) and initial.st_size==plan["iso_bytes"]
             and hashlib.file_digest(f,"sha256").hexdigest()==plan["iso_sha256"],
             "not exact read-only BeNeLux CD_7184")
        inventory,namespaces=provider.tree_inventory(r,f)
        for role in ROLES:
            name=provider.FILE_NAMES[role]
            lba,length,_=inventory[name]
            q=plan["resources"][role]
            need((lba,length)==(q["start_lba"],q["bytes"]),"original inventory source disagreement")
            raw=provider.at(r,f,lba*2048,length)
            d=sha(raw)
            need(d==q["sha256"],"original input differs from independent original digest")
            physical[role]=dict(bytes=length,sha256=d)
            if role=="ZONE.CFG":
                continue
            doc,pages=(raw,0) if role=="RD" else deflate(raw)
            physical[role].update(logical_bytes=len(doc),logical_sha256=sha(doc),zip1_pages=pages)
            docs[role]=doc
        need(provider.same_stat(initial,os.fstat(f.fileno())),"changed original while reading")
    nty=size(docs["CTY"],"CTY",3,178)
    nct=size(docs["CT"],"CT",20,14)
    ncl=size(docs["CL"],"CL",19,44)
    size(docs["RT"],"RT",22,None)
    nrl=size(docs["RL"],"RL",21,61)
    nrd=size(docs["RD"],"RD",4,60)
    cty,cl,rt,rl,rd,ct=(memoryview(docs[k]) for k in ("CTY","CL","RT","RL","RD","CT"))
    cty_owner=set(range(nty))
    # Some genuine CL rows are alternate names. Never impose one row per CTY
    # or derive every OEM RT owner from only RD's administrative ordinal.
    owners,groups,used_rd=set(),set(),set()
    counts=Counter()
    croot=struct.unpack_from("<BIBII",ct,FRAME)
    need(croot[0]==42 and croot[3:]==(0,ncl),"CT root does not cover CL")
    ckeys=set()
    for i,lab,off in struct.iter_unpack("<I36sI",cl[FRAME:]):
        need(i in cty_owner and off+26<=len(rt)-FRAME, "original CL edge outside CTY/RT")
        l,h,n=struct.unpack_from("<III",rt,FRAME+off)
        need(0<=l<=h<nrl and n>0 and off+12+n*14<=len(rt)-FRAME,"original RT root extent")
        k,_,_,start,num=struct.unpack_from("<BIBII",rt,FRAME+off+12)
        need((k,start,num)==(42,0,h-l+1), "original RT root window")
        owners.add(i); groups.add(off); ckeys.add((i,off))
        counts["CL_label_equals_CTY"]+=(
            lab.partition(b"\0")[0]==bytes(cty[FRAME+178*i+34:FRAME+178*i+70]).partition(b"\0")[0])
        for j in range(l,h+1):
            k=struct.unpack_from("<I",rl,FRAME+j*61)[0]
            need(k<nrd,"original RL reference outside RD")
            used_rd.add(k)
            counts["CL_RL_paths"]+=1
            counts["CL_RL_matches_primary_RD_owner"]+=struct.unpack_from("<I",rd,FRAME+60*k)[0]==i
    need(len(groups)>0 and len(owners)<nty and ncl>len(owners), "missing original alias/domain control")
    return dict(schema="omega018-original-search-structure-v1",scope="offline ordinary original read only",
      status="BLOCKER 001 / NO_GO",iso_sha256=plan["iso_sha256"],db_directory_lbas=namespaces,files=physical,
      cl_distinct_CTY=len(owners),cty_without_CL=len(cty_owner-owners),cty_rows=nty,cl_rows=ncl,ct_nodes=nct,
      rt_distinct_CL_offsets=len(groups),cl_rt_windows_verified=ncl,rl_rows=nrl,rd_rows=nrd,
      cl_unique_owner_root_pairs=len(ckeys),rd_distinct_reached=len(used_rd),checks=dict(counts),
      inference="Original proves CTY superset and aliases; authored mode holds absent RD search domains, not OEM alias rules.",
      zone_original_present=True,zone_install_requirement_proved=False,zone_author_emitted=False,
      live_provider=False,iso_created=False,accepted_gates=[])


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for p in ("repo","original"):
        parser.add_argument(p,type=Path)
    a=parser.parse_args()
    try:
        print(json.dumps(observations(a.repo,a.original),sort_keys=True,indent=2))
    except (ValueError,KeyError,OSError,zlib.error,struct.error) as e:
        parser.exit(2,"original control held: "+str(e)+"\n")
