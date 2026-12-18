"""Capacity-aware, source-preserving H26 MP0 geometry refinement and S7 reissue.

Only a non-installable laboratory intermediate. No altered OEM reader, transport
semantics, house numbers, S8/S9, IOF/IL, physical media or native acceptance.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import zlib

STAGES = Path(__file__).resolve().parent.parent
ARM = STAGES.parent/"omega-armageddon"
sys.path[:0] = [str(ARM/"factory"),str(STAGES/"h21_process"),str(STAGES/"h22_process"),
                 str(STAGES/"h23_process"),str(STAGES/"h25_process")]
from osm_lab import derive
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from tools.ncdr231_link.NATIVE_INTERPARCEL_LINKER import link, container, parcel_bytes
from tools.ncdr231_link.NCDR231_LINK_VERIFY import verify
from graph_scope import catalogue
from occurrence_binding import canon, require_binding, NEW_SOURCE
from typed_reissue import strict_json, NEW_GRAPH, NEW_BINDING, S5
from author_s7 import RD_PIN, TYPED_PIN
from s7_parcel_lab import install_decoded

OLD_CROSSWALK = "b691f308fbf301218b4e7f12d98264da05bb5c08cadf140492afd7af4149519d"
MAX_RAW, MAX_S5, MAX_PARCELS = 65535, 4096, 128
DEFAULT_RAW_RESERVE = 1024
ROW = struct.Struct("<HBI")
PROFILE = dict(lab_long_s4=True,lab_coincident_s0=True)
OLD_CONTROL = 0x00013018
CONTROL_ID = "8f93b19215c11ecc4ce1a0bad9870dc2aefb1b721c4c492aeebf3bfa8df3d966"


def digest(b): return sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise ValueError(why)


def checked_inputs(source, old, cross, binding, rd, typed):
    need(digest(source)==NEW_SOURCE and digest(old)==NEW_GRAPH and digest(rd)==RD_PIN,
         "wrong frozen source, graph or RD")
    need(digest(canon(cross["records"]))==OLD_CROSSWALK
         and cross["summary"]["records_sha256"]==OLD_CROSSWALK
         and cross["summary"]["mp0_sha256"]==NEW_GRAPH
         and cross["summary"]["source_sha256"]==NEW_SOURCE, "wrong old crosswalk")
    require_binding(binding,NEW_GRAPH,NEW_BINDING)
    need(binding["source_crosswalk_sha256"]==OLD_CROSSWALK and binding["source_sha256"]==NEW_SOURCE,
         "wrong source occurrence link")
    need(digest(canon(typed))==TYPED_PIN and typed["graph_sha256"]==NEW_GRAPH
         and typed["rd_sha256"]==RD_PIN and typed["occurrence_binding_sha256"]==NEW_BINDING,
         "wrong old typed associations")
    nr=struct.unpack_from("<I",rd,86)[0]
    need(nr==2976 and len(rd)==94+60*nr, "wrong old RD logical table")
    return nr


def raw_at(blob,row):
    _,_,_,_,where,size,stored=row
    d=zlib.decompressobj()
    raw=d.decompress(blob[where:where+stored],size+1)
    need(d.eof and not d.unused_data and not d.unconsumed_tail and len(raw)==size,"bad packed parcel")
    return raw


def source_ledger(cross, binding, typed, xy, pairs, rd):
    by_position={}
    for ident,(row,refs) in binding["records"].items():
        w,ver,o,a,b,*_=row
        need(ident==digest(canon(row)) and (w,o) not in by_position,"old identity mismatch")
        by_position[w,o]=(a,b,ident,refs)
    owners, occ, named, old_ids, partitions = {}, {}, {}, {}, defaultdict(set)
    for w,o,a,b,same,ha,hb,copies in cross["records"]:
        k=(w,o); end=tuple(sorted((a,b)))
        old_a,old_b,ident,refs = by_position[k]
        need((a,b)==(old_a,old_b) and pairs[k]==end and same==(a<b)
             and {c[0] for c in copies}=={ha[0],hb[0]}
             and {(p<<12)|e for p,e,*_ in copies}=={x for x,_ in refs}, "old occurrence/copy disagreement")
        need(k not in occ and ident not in old_ids, "duplicate source occurrence")
        occ[k]=(a,b,same,ident)
        old_ids[ident]=[len(copies),{(p,e) for p,e,*_ in copies}]
        for n,h in zip(end,(ha,hb),strict=True):
            need(n in xy and owners.setdefault(n,h[0])==h[0], "old owner disagrees")
            partitions[h[0]].add(n)
        if ident in typed["records"]:
            city,ri,slots=typed["records"][ident]
            need({(p,e) for kind,p,e in slots if kind==S5}==old_ids[ident][1]
                 and len(slots)==len(copies)
                 and unpack_owner(rd,ri)==city, "old typed RD domain/copies conflict")
            named[k]=(city,ri)
    need(set(owners)==set(xy) and set(occ)==set(pairs) and set(occ)==set(by_position)
         and len(named)==len(typed["records"]), "source/old coverage incomplete")
    return owners,occ,named,old_ids,partitions


def unpack_owner(rd, ri):
    need(type(ri) is int and 0<=ri<2976,"invalid RD ordinal")
    return struct.unpack_from("<I",rd,94+60*ri)[0]


class Planner:
    def __init__(self, xy, pairs, named, nr, reserve):
        need(type(reserve) is int and 0<=reserve<=8192,"invalid reserved raw bytes")
        self.xy, self.pairs, self.named, self.nr=xy,pairs,named,nr
        self.reserve=reserve
        self.incidence=defaultdict(list)
        for k,(a,b) in pairs.items():
            self.incidence[a].append(k)
            self.incidence[b].append(k)
        self.counts=Counter(xy.values())

    def incident(self,ids):
        return {s for n in ids for s in self.incidence[n]}

    def project(self,ids):
        xy=self.xy
        picks = sorted(self.incident(ids),key=self.pairs.__getitem__)
        if len(picks)>MAX_S5: return None
        owned=sorted(ids,key=lambda n:(xy[n],n))
        external=sorted({n for k in picks for n in self.pairs[k] if n not in ids},key=xy.__getitem__)
        local_ids={n:i for i,n in enumerate(owned)}
        ext_ids={n:i for i,n in enumerate(external)}
        edges=[tuple((False,local_ids[n]) if n in ids else (True,ext_ids[n]) for n in self.pairs[k])
               for k in picks]
        try:
            raw=parcel_bytes([xy[n] for n in owned],[xy[n] for n in external],edges,
                             lab_long_s4=True,lab_local_coincident=True)
        except ValueError as exc:
            if str(exc)=="lab edge or payload size":return None
            raise
        wire=b"".join(ROW.pack(i,0,self.named[k][1]) for i,k in enumerate(picks) if k in self.named)
        projected=len(raw)+len(wire)
        stored=None
        if projected<=MAX_RAW:
            full=install_decoded(raw,wire,read,self.nr)[0] if wire else raw
            stored=len(zlib.compress(full,9))
        return dict(raw_bytes=len(raw), projected_raw=projected, projected_stored=stored,
                    s5=len(picks), s7=len(wire)//7)

    def cuts(self,ids):
        links = [self.pairs[k] for k in self.incident(ids) if ids.issuperset(self.pairs[k])]
        xy=self.xy
        result=[]
        for axis in (0,1):
            seq=sorted(ids,key=lambda n:(xy[n][axis],xy[n][1-axis],n))
            rank={n:i for i,n in enumerate(seq)}
            crossings=[0]*(len(seq)+1)
            blocked=[0]*(len(seq)+1)
            for a,b in links:
                lo,hi=sorted((rank[a],rank[b]))
                crossings[lo+1]+=1;crossings[hi+1]-=1
                if self.counts[xy[a]]>1 or self.counts[xy[b]]>1:
                    blocked[lo+1]+=1;blocked[hi+1]-=1
            edges=state=0
            for k in range(1,len(seq)):
                edges+=crossings[k];state+=blocked[k]
                if state or xy[seq[k-1]][axis]==xy[seq[k]][axis]:continue
                skew=abs(2*k-len(seq))
                # Prefer low extra reciprocal load while keeping each child
                # between 1/4 and 3/4 by node count, when feasible.
                result.append(((skew>len(seq)//2,edges,skew,axis,k),seq))
        return sorted(result,key=lambda x:x[0])

    def fits(self,p):
        return (p is not None and p["projected_raw"]+self.reserve<=MAX_RAW
                and p["projected_stored"]<=MAX_RAW)

    def refine(self, ids, label, plan_rows):
        cur=self.project(ids)
        if self.fits(cur): return [(label,ids)]
        cuts=self.cuts(ids)
        need(bool(cuts),"no eligible spatial split; graph left unwritten")
        for (_,extra,_,axis,k),seq in cuts:
            first,second=set(seq[:k]),set(seq[k:])
            a,b=self.project(first),self.project(second)
            if self.fits(a) and self.fits(b):
                plan_rows.append(dict(old=label, axis=axis, extra_reciprocal=extra,
                                      original=cur, children=[a,b]))
                return [(label+"a",first),(label+"b",second)]
        # If no one-level feasible cut, recurse using closest balanced valid
        # boundary (preserves coincident groups). Never prune graph to fit.
        (_,extra,_,axis,k),seq=min(cuts,key=lambda z:(z[0][2],z[0][1],z[0][3:]))
        plan_rows.append(dict(old=label,axis=axis,extra_reciprocal=extra,original=cur,children=None))
        return self.refine(set(seq[:k]),label+"a",plan_rows)+self.refine(set(seq[k:]),label+"b",plan_rows)


def recover(blob, geometry, ordered, groups, xy, pairs, occ, named, old_ids):
    check=verify(blob,**PROFILE)
    cat=catalogue(blob)
    need(check["logical_edge_count"]==len(pairs) and len(ordered)==len(cat)==len(groups),
         "geometry readback disagrees")
    heads, coords, payloads, decoded = {},defaultdict(list),{},{}
    for i in range(len(cat)):
        raw=raw_at(blob,cat[i]); g=read(raw)
        need(raw==geometry[ordered[i]][1],"physical catalogue-to-payload mismatch")
        payloads[i]=raw;decoded[i]=g
        ids=sorted(groups[ordered[i]],key=lambda n:(xy[n],n))
        for n,h in zip(ids,sorted(g["nodes"]),strict=True):
            need(n not in heads and xy[n]==g["coordinates"][h],"S4 source/head identity mismatch")
            heads[n]=(i,h)
            coords[xy[n]].append((i,h))
    need(set(heads)==set(xy),"missing source node")
    keyed={tuple(heads[n] for n in pair):k for k,pair in pairs.items()}
    need(len(keyed)==len(pairs),"source indexed identity collision")
    copies=defaultdict(list)
    s7=defaultdict(list)
    for p,g in decoded.items():
        for e,rec in enumerate(g["edges"]):
            indices=[]
            for f,slot in rec["ends"]:
                if f:
                    candidates=coords[g["secondary"][slot]]
                    need(len(candidates)==1 and candidates[0][0]!=p,"ambiguous new external head")
                    indices.append(candidates[0])
                else:
                    need(slot in g["nodes"],"S5 points at non-head")
                    indices.append((p,slot))
            key=tuple(indices)
            need(key in keyed,"extra physical edge or wrong oriented endpoints")
            k=keyed[key]
            copies[k].append([p,e,*[[f,slot] for f,slot in rec["ends"]]])
            if k in named:
                s7[p].append((e,named[k][1]))
    rows, newer, old_cuts, new_cuts, count= [], {}, 0, 0, 0
    for k,(a,b,same,ident) in occ.items():
        h1,h2=(heads[n] for n in pairs[k])
        required={h1[0],h2[0]}
        new=sorted(copies[k]); previous=old_ids[ident][0]
        need(previous<=len(new)==len(required) and {x[0] for x in new}==required,
             "lost or duplicated existing reciprocal incidence")
        old_cuts+=previous==2;new_cuts+=len(new)==2;count+=len(new)
        newer[ident]=(k,[(p,e) for p,e,*_ in new])
        rows.append([*k,a,b,same,list(h1),list(h2),new])
    return sorted(rows),newer,s7,payloads,dict(old_reciprocals=old_cuts,
            new_reciprocals=new_cuts,added_reciprocals=new_cuts-old_cuts,physical_s5=count)


def compile_lab(source, old, cross, old_binding, rd, typed, *, reserve=DEFAULT_RAW_RESERVE):
    nr=checked_inputs(source,old,cross,old_binding,rd,typed)
    xy,pairs,_,_=derive(source,**PROFILE)
    owners,occ,named,old_ids,old_groups=source_ledger(cross,old_binding,typed,xy,pairs,rd)
    need(len(xy)==106061 and len(pairs)==114653 and len(named)==43374, "canonical count drift")
    need(set(old_groups)==set(range(len(catalogue(old)))),"old source owner set")
    plan=Planner(xy,pairs,named,nr,reserve)
    groups={}; split=[]
    for ordinal, members in sorted(old_groups.items()):
        label=f"p{ordinal:03}"
        groups.update(plan.refine(members,label,split))
    need(split and len(groups)<=MAX_PARCELS,"wrong overflow profile or parcel limit")
    assignments={n:p for p,ids in groups.items() for n in ids}
    need(assignments.keys()==owners.keys() and sum(map(len,groups.values()))==len(owners),
         "new ownership lost/repeated source head")
    need(all(owner==int(assignments[n][1:4]) for n,owner in owners.items()),"not a refinement")
    geom_parcels=link(xy,list(pairs.values()),assignments,**PROFILE)
    blob,ordered=container(geom_parcels)
    need(blob[:86]==old[:86] and blob[90:112]==old[90:112] and blob!=old,"header or root extent changed")
    parsed,new_ids,s7,payloads,counts=recover(blob,geom_parcels,ordered,groups,xy,pairs,occ,named,old_ids)
    original=catalogue(old)
    unchanged=0
    for i,label in enumerate(ordered):
        if label[4:]:continue
        old_p=int(label[1:4])
        need(raw_at(old,original[old_p])==payloads[i],"unsplit physical payload drift")
        unchanged+=1
    physical, max_raw, max_stored=[], 0, 0
    for p,raw in sorted(payloads.items()):
        rr=s7.get(p,[])
        wire=b"".join(ROW.pack(e,0,ri) for e,ri in sorted(rr))
        need(len(set(e for e,_ in rr))==len(rr),"duplicate typed S7 reference")
        full,g,_=install_decoded(raw,wire,read,nr) if wire else (raw,read(raw),None)
        stored=len(zlib.compress(full,9))
        max_raw=max(max_raw,len(full));max_stored=max(max_stored,stored)
        need(len(full)+reserve<=MAX_RAW and stored<=MAX_RAW and len(g["edges"])<=MAX_S5,
             "final limits/reserve exceeded")
        if rr:
            physical.append(dict(parcel=p,rows=len(rr),wire_hex=wire.hex(),wire_sha256=digest(wire)))
    graph_pin=digest(blob)
    cw=dict(summary=dict(schema="mp0-physical-crosswalk-v1",source_sha256=NEW_SOURCE,
             mp0_sha256=graph_pin,logical_edges=len(pairs),source_heads=len(xy),
             physical_s5=counts["physical_s5"],reciprocal_pairs=counts["new_reciprocals"],
             records_sha256=digest(canon(parsed)),release="NO_GO",address_inference=False),records=parsed)
    fresh_typed=dict(schema="h26-typed-rd-occurrence-v1",release="NO_GO",native_accepted=False,
                      graph_sha256=graph_pin,rd_sha256=RD_PIN,source_sha256=NEW_SOURCE,
                      old_typed_manifest_sha256=TYPED_PIN,
                      crosswalk_records_sha256=cw["summary"]["records_sha256"],records={})
    for ident,(k,refs) in new_ids.items():
        if k in named:
            city,ri=named[k]
            fresh_typed["records"][ident]=[city,ri,[[S5,p,e] for p,e in refs]]
    need(fresh_typed["records"].keys()==typed["records"].keys() and
         all(v[:2]==typed["records"][i][:2] for i,v in fresh_typed["records"].items()),
         "logical address owners not preserved")
    fresh_pin=digest(canon(fresh_typed))
    manifest=dict(schema="h26-author-s7-detached-v1",release="NO_GO",native_accepted=False,installable=False,
                  graph_sha256=graph_pin,rd_sha256=RD_PIN,typed_manifest_sha256=fresh_pin,
                  old_typed_manifest_sha256=TYPED_PIN,
                  source_sha256=NEW_SOURCE,crosswalk_records_sha256=cw["summary"]["records_sha256"],
                  rd_filter=None,order="parcel,S5,RD",occurrences=len(named),
                  multi_copy_occurrences=sum(len(v)==2 for k,v in new_ids.values() if k in named),
                  physical_rows=sum(x["rows"] for x in physical),parcels=physical)
    _,control=new_ids[CONTROL_ID]
    need(old_ids[CONTROL_ID][1]=={divmod(OLD_CONTROL,4096)} and bool(control),"control occurrence drift")
    proof=dict(scope="source-preserving geometry refinement; detached S7; no media or real routing",
        source_sha256=NEW_SOURCE,old_graph_sha256=NEW_GRAPH,
        graph_sha256=graph_pin,crosswalk_records_sha256=cw["summary"]["records_sha256"],
        private_crosswalk_file_sha256=digest(canon(cw)+b"\n"),
        private_s7_sha256=digest(canon(manifest)+b"\n"),
        typed_manifest_sha256=fresh_pin, source_occurrences=len(pairs), source_heads=len(xy), rd_sha256=RD_PIN,
        old_parcels=len(old_groups),parcels=len(groups), unchanged_payloads=unchanged,cuts=split,
        s7_rows=manifest["physical_rows"],s7_occurrences=manifest["occurrences"],
        old_s7_rows_preserved=sum(len(v[2]) for v in typed["records"].values()),
        new_necessary_s7_copies=(manifest["physical_rows"]-sum(len(v[2]) for v in typed["records"].values())),
        s7_multi_copies=manifest["multi_copy_occurrences"],
        max_s7_raw=max_raw,max_s7_stored=max_stored,reserved_raw_bytes=reserve,
        min_actual_raw_headroom=MAX_RAW-max_raw,min_actual_stored_headroom=MAX_RAW-max_stored,
        unchanged_root_bounds=True,unchanged_header_version_bytes=True, **counts,
        kosmichna={"source_identity_sha256":CONTROL_ID,"old_key":f"0x{OLD_CONTROL:08x}",
                   "new_keys":[f"0x{(p<<12)|e:08x}" for p,e in control]},
        native_accepted=False,installable=False,release="NO_GO")
    return blob,cw,fresh_typed,manifest,proof


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for field in ("source","old_graph","crosswalk","bindings","rd","typed","out"):
        p.add_argument(field,type=Path)
    p.add_argument("--reserve-raw",type=int,default=DEFAULT_RAW_RESERVE,
                   help="capacity allowance only, no emitted filler or numeric records")
    a=p.parse_args()
    source,old,rd=(f.read_bytes() for f in (a.source,a.old_graph,a.rd))
    cross,binding,typed=(strict_json(f.read_bytes()) for f in (a.crosswalk,a.bindings,a.typed))
    blob,cw,fresh_typed,s7,proof=compile_lab(source,old,cross,binding,rd,typed,reserve=a.reserve_raw)
    a.out.mkdir()
    for name,data in (("Region.NON_DRIVABLE_FIXTURE.mp0lab",blob),
        ("NEW-CROSSWALK.private.json",canon(cw)+b"\n"),("FRESH-TYPED.private.json",canon(fresh_typed)+b"\n"),
        ("FRESH-S7.private.json",canon(s7)+b"\n")):
        with (a.out/name).open("xb") as f:f.write(data)
    print(json.dumps(proof,sort_keys=True,indent=2))


if __name__=="__main__":
    main()

