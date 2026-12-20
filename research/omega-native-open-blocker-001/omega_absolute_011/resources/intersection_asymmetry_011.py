#!/usr/bin/env python3
"""Check a false author's IOF/IL shortcut against exact original bytes.

Nothing here emits IL, IOF, a cross-street choice, or a maneuver.
"""
from argparse import ArgumentParser
from collections import Counter, defaultdict
import hashlib
import os
from pathlib import Path
import stat
from struct import pack, unpack_from
import subprocess

from author_address_index_011 import BASE, TREE, OLD, PACK_PIN, loaded, need, pretty, sha

IL_HELPER = "il_iof_rebuild_010.py"
IL_PIN = "87fc2d542b48b102f2438462b314224047b3452ddc05bf8b586792ab73638461"


def quantify(directed, city):
    out=Counter()
    head_samples=defaultdict(dict)
    hh=hashlib.sha256()
    for owner,targets in sorted(directed.items()):
        for target,head in sorted(targets.items()):
            other=directed.get(target)
            if other is None:
                out["target_owner_implicit_not_in_test"]+=1
                continue
            back=other.get(owner)
            area="same_city" if city[owner]==city[target] else "different_city"
            status=("reverse_missing" if back is None else "same_head" if back==head else "different_head")
            out["both_owners_explicit_directed_rows"]+=1
            # Include asymmetry without accidentally counting symmetric pairs twice.
            if back is not None and owner>target:
                continue
            out[f"{area}.{status}"]+=1
            first=head_samples[area].setdefault(status,(owner,target,head,back))
            hh.update(pack("<IIII",owner,target,head,0xFFFFFFFF if back is None else back))
    return dict(out),head_samples,hh.hexdigest()


def original_case(repo,code,src,packer,pair):
    coh=packer.helper(repo,"coherence")
    f=os.open(src,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(f,"rb") as stream:
        st=os.fstat(stream.fileno())
        need(stat.S_ISREG(st.st_mode) and 64*2048<st.st_size<=1<<30 and
             hashlib.file_digest(stream,"sha256").hexdigest()==coh.PIN_ISOS[code],
             "original edition size/hash")
        helper=coh.helpers(repo)
        extents=coh.directories(stream,helper,st.st_size)

        def where(role):
            hits=[x for k,x in extents.items() if k.endswith("."+role)]
            need(len(hits)==1 and not hits[0][2],"missing or ambiguous original role")
            return hits[0][:2]

        def read(role):
            at,sz=where(role)
            need(94<=sz<=packer.MAX_BYTES, "bounded resource extent")
            return helper.at(stream,at,sz,st.st_size)

        rd=read("RD")
        io,il = (coh.zip1(read(r))[0] for r in ("IOF","IL"))
        ga,gs=where("MP0")
        gp=helper.at(stream,ga,114,st.st_size)
        need(rd[:84]==io[:84]==il[:84] and rd[48:64]==gp[48:64],
             "mixed original graph/IOF/RD identity")
        n, extent=pair.header(rd,4)
        need(extent==len(rd)==94+60*n,"wrong original RD framing")
        owner_city=[unpack_from("<I",rd,94+60*i)[0] for i in range(n)]
        existing={owner:{target:head for target,head,_ in rows}
                  for owner,hint,rows in pair.source_decisions(io,il,n) if hint is None}
        stats,examples,census=quantify(existing,owner_city)

        # A second lookup uses only each owner's stored absolute location/count
        # and independent terminator scans, not the grouped index above.
        def direct(owner,target):
            off,count=unpack_from("<IH",io,94+6*owner)
            need(off>=94 and count>1,"control owner is not exact explicit IOF")
            for _ in range(count):
                found,head=unpack_from("<II",il,off)
                row_end=il.index(0,off+11,min(off+57,len(il)))+1
                if found==target:
                    return head
                off=row_end
            return None

        anchors=defaultdict(set)
        for area,cs in examples.items():
            for mode,(a,b,h,k) in cs.items():
                need(direct(a,b)==h and direct(b,a)==k,"original direct pointer control differs")
                for value in (h,k):
                    if value is not None:
                        pp,nn=divmod(value,4096)
                        anchors[pp].add(nn)
        readback=pair.verify_physical_heads(stream,ga,gs,anchors)
    return {"iso_sha256":coh.PIN_ISOS[code],"rd_sha256":sha(rd),"iof_sha256":sha(io),"il_sha256":sha(il),
            "explicit_road_owner_lists":len(existing),"directed_shared_scope_totals":stats,
            "paired_observations_sha256":census,"readback_actual_selected_s4":readback,
            "independent_pointer_controls":sum(map(len,examples.values()))}


def experiment(repo, originals):
    need(subprocess.check_output(["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"],
                                 text=True,timeout=20).strip()==BASE,"expected exact OMEGA 010 checkout")
    packer = loaded(repo/TREE/OLD/"pdx_pack_010.py","pdx_pack_010",PACK_PIN)
    pair = loaded(repo/TREE/OLD/IL_HELPER,"omega011_intersection_original_reader",IL_PIN)
    outputs={}
    for item in originals:
        code,sep,where=item.partition("=")
        need(sep and code in packer.ID_ORDER and code not in outputs,"invalid exact edition argument")
        outputs[code]=original_case(repo,code,Path(where),packer,pair)
    need(outputs,"no editions matched")
    return {"schema":"omega011-original-directed-il-reciprocity-v1","base":BASE,
            "originals":outputs,"queries_native":False,"release":"NO_GO","author_files_emitted":[],
            "scope":"both owner lists explicitly stored; an implicit owner is excluded, not called absent"}


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--original",action="append",required=True)
    a=p.parse_args()
    try:
        print(pretty(experiment(a.repo,a.original)).decode("ascii"),end="")
    except (KeyError,ValueError,OSError,subprocess.SubprocessError) as e:
        p.exit(2,"IL011 rejected: "+str(e)+"\n")
