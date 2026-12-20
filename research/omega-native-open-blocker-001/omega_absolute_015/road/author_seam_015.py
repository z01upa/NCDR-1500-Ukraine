#!/usr/bin/env python3
"""Compile exact, author-only reciprocal decoded seams and check stock numeric behavior."""
from argparse import ArgumentParser
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import struct
import subprocess
import sys

BASE = "7ca5eeff19c899cbe3550819282d80dbee7473d6"
TREE = Path("research/omega-native-open-blocker-001")
TURN14 = "omega_absolute_014/road/author_turn_014.py"
TURN14_SHA = "9463c482eeee985ed18c6fb09c93a7f19246c2aea454c8244f997bcb121ecc3c"
FIXTURE_FILE = "AUTHOR-SEAM-015.fixture.json"
FIXTURE_SHA = "6e420c82b4e5c1fddddfe4545977bac9d2474ccba63f4a09039a5fc4db8cce9f"
SCOPE = "FICTIONAL PAIRED DECODED PARCELS; NON_DRIVABLE"
BINDING = "omega015-author-seam-binding-v1"
RECEIPT = "omega015-author-seam-receipt-v1"
HOLD = "BLOCKER 001 / NO_GO"
S5 = struct.Struct("<HHBBHHI")
DIR = struct.Struct("<23H")
SENTINEL = 0xfffffffe
NATIVE_MODE = 1
PARTS = ("A", "B")


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(b):
    return sha256(b).hexdigest()


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()


def u32(raw, at):
    return struct.unpack_from("<I", raw, at)[0]


def fixture():
    raw=Path(__file__).with_name(FIXTURE_FILE).read_bytes()
    need(digest(raw)==FIXTURE_SHA,"fictional source does not match the pinned fixture")
    return json.loads(raw)


def load_pinned(repo):
    rev = subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), "rev-parse", "HEAD"],
                                  text=True, timeout=20).strip()
    need(rev == BASE, "expected exact OMEGA 014 revision")
    source = repo / TREE / TURN14
    b = source.read_bytes()
    need(digest(b) == TURN14_SHA, "frozen road dependency differs")
    m = module_from_spec(spec_from_file_location("_o15_pinned_road_compiler", source))
    sys.modules[m.__name__] = m
    exec(compile(b, str(source), "exec"), vars(m))
    return m


@dataclass(frozen=True)
class Model:
    nodes: dict
    edges: dict
    layouts: dict
    pals: dict
    denies: frozenset
    graph_sha256: str


def parse_model(doc, old):
    need(type(doc) is dict and set(doc) == {"scope","nodes","edges","definition","local_exclusions"}
         and doc["scope"] == SCOPE, "not the fictional non-release source schema")
    nodes={}
    need(type(doc["nodes"]) is list and 2 <= len(doc["nodes"]) <= 16,"bounded source nodes required")
    for name, part, x, y, z in doc["nodes"]:
        need(old.token(name) and name not in nodes and part in PARTS
             and type(x) is type(y) is type(z) is int
             and abs(x) < 18_000_000 and abs(y) < 9_000_000 and -128 <= z <= 127, "invalid typed node")
        nodes[name] = (part,x,y,z)
    need(len({v[1:] for v in nodes.values()}) == len(nodes),"ambiguous full typed node")
    edges={}
    need(type(doc["edges"]) is list and 1 <= len(doc["edges"]) <= 32, "bounded source edges required")
    for name, a, b, c, r in doc["edges"]:
        need(old.token(name) and name not in edges and a in nodes and b in nodes
             and nodes[a][1:3] != nodes[b][1:3] and type(c) is type(r) is int
             and (c,r) in old.CLASSES,"invalid typed edge")
        edges[name] = a,b,c,r,old.metric(nodes[a][1:],nodes[b][1:])
    need(set(x for a,b,*_ in edges.values() for x in (a,b)) == set(nodes),"unowned node")
    need(type(doc["definition"]) is dict and set(doc["definition"]) == set(PARTS),"wrong parcel schema")
    layouts,pals = {},{}
    for part, (parcel, first, second) in doc["definition"].items():
        wanted={e for e, row in edges.items() if part in (nodes[row[0]][0],nodes[row[1]][0])}
        need(type(parcel) is int and 0 < parcel < 8192 and parcel not in pals.values()
             and all(type(order) is list and len(order)==len(wanted) and set(order)==wanted
                     for order in (first,second)), "part loses or duplicates an exact physical edge")
        pals[part] = parcel
        layouts[part] = tuple(first),tuple(second)
    denies = set()
    seen = set()
    for witness, head, incoming, outgoing in doc["local_exclusions"]:
        k = (head,incoming,outgoing)
        need(old.token(witness) and witness not in seen and k not in denies and head in nodes
             and incoming in edges and outgoing in edges and incoming != outgoing
             and head in edges[incoming][:2] and head in edges[outgoing][:2],
             "denial not bound to two exact local arms")
        denies.add(k)
        seen.add(witness)
    return Model(nodes,edges,layouts,pals,frozenset(denies),digest(canonical(doc)))


def wire_body(model, part, order, restrictions):
    local_names = tuple(sorted((n for n,v in model.nodes.items() if v[0]==part),
                               key=lambda n: model.nodes[n][1:3]))
    local = {n:i for i,n in enumerate(local_names)}
    en = model.layouts[part][order]
    ordered = {e:i for i,e in enumerate(en)}
    foreign_names = tuple(dict.fromkeys(n for e in en for n in model.edges[e][:2] if n not in local))
    foreign = {n:i for i,n in enumerate(foreign_names)}
    sw = {}
    heads = []
    for n in local_names:
        arms = tuple((e, model.edges[e][:2].index(n)) for e in en if n in model.edges[e][:2])
        need(1 <= len(arms) <= 4, "fictional page not in narrow S4 domain")
        for k,(edge, side) in enumerate(arms):
            sw[n,edge] = k
        om = sum(side << k for k,(_,side) in enumerate(arms))
        arr = [ordered[e] for e,_ in arms]
        heads.append(struct.pack("<BB4H", len(arms) | (om<<4), 0, *(arr+[0]*(4-len(arr)))))
    def coordinates(names, external):
        pts = [model.nodes[n][1:] for n in names]
        if not pts:
            return b"", b""
        enc = "<hh" if external else "<Hh"
        raw = struct.pack("<Hii",len(pts)-1,*pts[0][:2])
        raw += b"".join(struct.pack(enc,b[0]-a[0],b[1]-a[1]) for a,b in zip(pts,pts[1:]))
        tags = b"".join(struct.pack("<Hb",i,z) for i,(_,_,z) in enumerate(pts) if z)
        return raw,tags
    ends = []
    for e in en:
        a,b,c,sub,length=model.edges[e]
        flags = 0x300 | c<<3 | sub
        mask, ids = [], []
        for side, n in enumerate((a,b)):
            if n in local:
                m = 1 << sw[n,e]  # existing self-exclusion; markers are not traffic permission
                if restrictions:
                    for head,i,o in model.denies:
                        if (head,o)==(n,e):
                            m |= 1 << sw[n,i]
                mask.append(m)
                ids.append(local[n])
            else:
                flags |= 0x1000<<side
                mask.append(255)  # foreign side is not used as ordered local incidence
                ids.append(foreign[n])
        ends.append(S5.pack(flags,0,*mask,*ids,length))
    p0,p1 = coordinates(local_names, False)
    p2,p3 = coordinates(foreign_names, True)
    sect = (p0,p1,p2,p3,b"".join(heads),b"".join(ends),b"",b"",b"",b"",b"")
    cnt = (len(local_names),len(p1)//3,len(foreign_names),len(p3)//3,len(heads),len(ends),0,0,0,0,0)
    table=[]
    at=46
    for section,count in zip(sect,cnt,strict=True):
        table.extend((at,count))
        at+=len(section)
    return DIR.pack(*table,0)+b"".join(sect),local_names,en


@dataclass(frozen=True)
class Pane:
    raw: bytes
    nodes: tuple
    ext: tuple
    s4: dict
    s5: tuple

    def end(self, edge, side):
        row=self.s5[edge]
        index=row[4+side]
        foreign=bool(row[0]&(0x1000<<side))
        return foreign,index,(self.ext if foreign else self.nodes)[index]


def read_body(raw, *, require_both=True):
    need(type(raw) is bytes and 46 < len(raw) < 1024, "outside bounded authored body")
    table=DIR.unpack_from(raw)
    offs=(*table[:22:2],len(raw))
    cnt=table[1:22:2]
    need(offs[0]==46 and list(offs)==sorted(offs) and table[-1]==0
         and all(not cnt[i] and offs[i]==offs[i+1] for i in range(6,11)), "wrong body extents")
    sub=tuple(raw[a:b] for a,b in zip(offs,offs[1:]))
    def points(i):
        if not cnt[i]:
            need(not sub[i] and not sub[i+1] and not cnt[i+1], "nonempty undeclared typed section")
            return ()
        run,x,y=struct.unpack_from("<Hii",sub[i])
        need(run==cnt[i]-1 and len(sub[i])==10+4*run and len(sub[i+1])==3*cnt[i+1],
             "wrong packed coordinate or tag extent")
        tag_map=dict(struct.iter_unpack("<Hb",sub[i+1]))
        need(len(tag_map)==cnt[i+1] and all(j<cnt[i] for j in tag_map),
             "duplicate or invalid signed tag")
        out=[(x,y,tag_map.get(0,0))]
        for j,(dx,dy) in enumerate(struct.iter_unpack("<hh" if i==2 else "<Hh",sub[i][10:]),1):
            x,y=x+dx,y+dy
            out.append((x,y,tag_map.get(j,0)))
        need(len(set(out))==len(out),"duplicate physical full tuple")
        return tuple(out)
    loc,ext=points(0),points(2)
    need(cnt[0]==cnt[4] and len(sub[4])==cnt[4]*10 and len(sub[5])==cnt[5]*S5.size,
         "unexpected S4/S5 density")
    s4,s5={},tuple(S5.iter_unpack(sub[5]))
    found=Counter()
    for h, (d,pad,*v) in enumerate(struct.iter_unpack("<BB4H",sub[4])):
        n=d&15
        need(1<=n<=4 and pad==0 and len(set(v[:n]))==n
             and not any(v[n:]) and not (d>>4)>>n, "invalid narrow S4")
        row=tuple((e, (d>>(4+j))&1) for j,e in enumerate(v[:n]))
        for e,s in row:
            need(e<len(s5) and not s5[e][0]&(0x1000<<s) and s5[e][4+s]==h
                 and not s5[e][2+s]>>n, "S4 role mismatch or mask outside local slots")
            found[e,s]+=1
        s4[h]=row
    nonlocal_ord=set()
    for e,row in enumerate(s5):
        f,op,ma,mb,a,b,length=row
        need(not f&0xc000 and (f&0x300==0x300 if require_both else bool(f&0x300))
             and op==0 and 0<length<65536,
             "unsupported fixture edge fields")
        need(f&0x3000!=0x3000,"both endpoints foreign")
        for s,(o,m) in enumerate(((a,ma),(b,mb))):
            external=bool(f&(0x1000<<s))
            need(o < (len(ext) if external else len(loc))
                 and found[e,s] == int(not external), "unbound typed owner")
            if external:
                need(m==255, "foreign placeholder mask was used as local role")
                nonlocal_ord.add(o)
    need(nonlocal_ord==set(range(len(ext))),"unclaimed author S2 slot")
    return Pane(raw,loc,ext,s4,s5)


def fingerprint(p, e, typed=True):
    row=p.s5[e]
    ends=tuple(p.end(e,s)[2] for s in (0,1))
    if not typed:
        ends=tuple(x[:2] for x in ends)
    # Zero geometry section is enforced by read_body. Pairing includes ordered straight metric and class.
    return ends,row[0]&~0x3000,row[1],row[-1]


def reciprocal(a,b):
    peers={}
    for e,row in enumerate(a.s5):
        foreign=row[0]&0x3000
        if not foreign:
            continue
        want=0x3000^foreign
        matches=[i for i,r in enumerate(b.s5) if (r[0]&0x3000)==want
                 and fingerprint(a,e)==fingerprint(b,i)]
        need(len(matches)==1,"missing or ambiguous reciprocal typed physical copy")
        peers[e]=matches[0]
    need(len(set(peers.values()))==len(peers)==sum(bool(x[0]&0x3000) for x in b.s5),
         "receiver lacks a unique reverse owner")
    return peers


def owner_desc(page, parcel, edge):
    foreign_side = 0 if page.end(edge,0)[0] else 1
    foreign, entry, _ = page.end(edge,foreign_side)
    local, head, _ = page.end(edge,1-foreign_side)
    need(foreign and not local and (edge,1-foreign_side) in page.s4[head],"missing exact owner arm")
    return {"parcel":parcel,"edge":edge,"local_head":head,"local_side":1-foreign_side,
            "foreign_ordinal":entry}


def compile_layout(model, order, *, restricted=True):
    bundles={p:wire_body(model,p,order,restricted) for p in PARTS}
    panes={p:read_body(bundles[p][0]) for p in PARTS}
    a,b=panes["A"],panes["B"]
    peers=reciprocal(a,b)
    need(reciprocal(b,a)=={b_:a_ for a_, b_ in peers.items()},"non-reciprocal typed pairing")
    out=[]
    for ea,eb in peers.items():
        label=bundles["A"][2][ea]
        need(label==bundles["B"][2][eb],"named oracle disagrees with raw-byte pairing")
        aliased=[i for i,x in enumerate(b.s5) if x[0]&0x3000==(0x3000^(a.s5[ea][0]&0x3000))
                 and fingerprint(a,ea,False)==fingerprint(b,i,False)]
        out.append({"label":label, "A":owner_desc(a,model.pals["A"],ea),
                    "B":owner_desc(b,model.pals["B"],eb),
                    "ordered_endpoints":[list(a.end(ea,s)[2]) for s in (0,1)],
                    "length":a.s5[ea][-1],"xy_only_matching_candidates":len(aliased)})
    bind={"schema":BINDING,"scope":SCOPE,"graph_sha256":model.graph_sha256,
          "page_sha256":{p:digest(panes[p].raw) for p in PARTS}, "parcel_ids":model.pals,
          "reciprocals":sorted(out,key=lambda x:x["label"]), "release":HOLD,
          "live_provider_resolved":False,"author_H26_modified":False}
    return bundles,panes,bind


def lookup(binding, panes, part, edge, local_side, received_tuple):
    need(part in PARTS and type(edge) is int and type(local_side) is int and local_side in (0,1),
         "wrong typed source scope")
    need(binding["schema"]==BINDING and binding["scope"]==SCOPE
         and binding["page_sha256"]=={p:digest(panes[p].raw) for p in PARTS},
         "stale seam graph or physical revisions")
    available=[r for r in binding["reciprocals"] if r[part]["edge"]==edge and r[part]["local_side"]==local_side]
    need(len(available)==1,"not a reciprocal physical source side")
    row=available[0]
    src=panes[part].end(edge,1-local_side)
    need(src[0] and src[2]==received_tuple,"wrong signed far tuple or side")
    peer="B" if part=="A" else "A"
    target=row[peer]
    match=reciprocal(panes[part],panes[peer]).get(edge)
    need(match==target["edge"] and owner_desc(panes[part],binding["parcel_ids"][part],edge)==row[part]
         and owner_desc(panes[peer],binding["parcel_ids"][peer],match)==target,
         "binding differs from the exact wire role")
    return target


def stock_controls(model,bundles,panes,bind,old,succ,delta,typ,rt):
    rt.norms.clear()
    rt.outputs.clear()
    pgs={}
    for part in PARTS:
        p=panes[part]
        parsed=typ.parse_page(p.raw)
        need(not parsed.issues and not parsed.blocked,"separate incidence reader disagrees")
        sh4,rows=rt.j.wire_rows(p.raw)
        heads=dict(rt.j.heads(sh4,rows))
        need(heads==p.s4,"unchanged wire reader disagrees")
        tags=lambda seq:tuple((x,y,z&0xffff) for x,y,z in seq)
        pgs[part]=succ.Page(model.pals[part],p.raw,heads,rows,tags(p.nodes),tags(p.ext))
    gate,total=[],Counter()
    forwards,reverse=set(),set()
    for part in PARTS:
        pg=pgs[part]
        names,en=bundles[part][1:]
        for h,arms in pg.heads.items():
            total["heads"]+=1
            primary,secondary,orientation,_,_=rt.fetch(pg,h,NATIVE_MODE)
            t=delta.terms(pg,h)
            f,r,_=delta.numeric_rows(t)
            for i,(e,s) in enumerate(arms):
                p1=primary[52*i:52*(i+1)]
                q1=secondary[52*i:52*(i+1)]
                far,ext,triplet=pg.ends_at(e,1-s)
                if ext:
                    # This is exactly the observed hard native boundary, not a returned foreign local key.
                    need(u32(p1,20+4*(1-s))==u32(q1,0)==SENTINEL
                         and succ.typed(q1,4)==triplet, "expected stock unresolved foreign sentinel")
                    raw8,num8,_,_=rt.j.project(rt.n,rt.norms[pg.p],pg.p,h,8,NATIVE_MODE)
                    q8=raw8[52*(8+i):52*(9+i)]
                    need(num8==len(arms) and u32(q8,0)==SENTINEL and succ.typed(q8,4)==triplet,
                         "stock mode8 contradicts mode2 typed boundary")
                    peer=lookup(bind,panes,part,e,s,panes[part].end(e,1-s)[2])
                    pp=pgs["B" if part=="A" else "A"]
                    ph,pe,ps=(peer[x] for x in ("local_head","edge","local_side"))
                    total["foreign_mode2_mode8_pairs"]+=1
                else:
                    pp=pg
                    ph,pe,ps=far,e,1-s
                rp=rt.fetch(pp,ph,NATIVE_MODE)[0]
                at=52*pp.slot(ph,pe)+28+12*ps
                previous=rp[at:at+12]
                need(succ.typed(previous)==triplet,"true peer local tuple changed")
                chosen,state,log=succ.find_anchor(rt,pg,h,NATIVE_MODE,previous)
                need(chosen==i and state[:2]==orientation,"unchanged typed finder picked another arm")
                total["typed_matches"]+=1
                total["typed_match_steps"]+=log["steps"]
                for direction,row,dst in ((1,f,forwards),(0,r,reverse)):
                    bits,steps,_=delta.checked_dispatch(rt,state,primary,i,direction,row[i],t)
                    total["dispatcher_calls"]+=1
                    total["dispatcher_steps"]+=steps
                    for j,(out,_) in enumerate(arms):
                        survived,gs=succ.run_gate(rt.n,j,bits)
                        total["individual_gate_checks"]+=1
                        total["gate_steps"]+=gs
                        need(survived==not_bit(bits,j),"stock candidate gate contradicts expected mask")
                        if not survived and i!=j:
                            dst.add((names[h],en[e],en[out]))
                gate.append([part,h,e,s,digest(p1),digest(q1)])
    need({(h,b,a) for h,a,b in forwards}==reverse,"stock branch did not transpose local exclusions")
    return {"counts":dict(total),"forward_nondiagonal":sorted(forwards),
            "reverse_nondiagonal":sorted(reverse),"arm_record_hashes":gate}


def not_bit(bits,j):
    return not (bits&(1<<j))


def negatives(model,bundles,panes,bind,permuted):
    cases={}
    def refuse(name,fn):
        try:
            fn()
        except ValueError as e:
            cases[name]=str(e)
        else:
            raise ValueError("negative accepted: "+name)
    blue=bind["reciprocals"][0]
    e=blue["A"]["edge"]
    s=blue["A"]["local_side"]
    pt=tuple(blue["ordered_endpoints"][1])
    refuse("same_XY_wrong_tag",lambda:lookup(bind,panes,"A",e,s,(*pt[:2],-2)))
    refuse("foreign_side_passed_as_local",lambda:lookup(bind,panes,"A",e,1-s,pt))
    refuse("wrong_order_same_graph",lambda:lookup(bind,permuted,"A",e,s,pt))
    # Rebind plausible bodies in a fresh, read-only negative. Bad buffers never go into OEM code.
    b=panes["B"]
    at=DIR.unpack_from(b.raw)[10]+S5.size*blue["B"]["edge"]+10
    wrong=b.raw[:at]+struct.pack("<I",b.s5[blue["B"]["edge"]][-1]+1)+b.raw[at+4:]
    refuse("reciprocal_metric_mismatch",lambda:reciprocal(panes["A"],read_body(wrong)))
    at=DIR.unpack_from(b.raw)[10]+S5.size*blue["B"]["edge"]
    wrong=b.raw[:at]+struct.pack("<H",b.s5[blue["B"]["edge"]][0]^8)+b.raw[at+2:]
    refuse("reciprocal_class_mismatch",lambda:reciprocal(panes["A"],read_body(wrong)))
    return cases


def run(repo, modules, output):
    old=load_pinned(repo)
    src=fixture()
    model=parse_model(src,old)
    need(model.denies=={("JOIN","FEED","RED"),("PEER_BLUE","BLUE","BLUE_GO")},
         "independent authored source exclusions changed")
    succ=old.exact_helper(repo,"omega_absolute_011/navigation/native_successor_011.py","_o15_succ")
    delta=old.exact_helper(repo,"omega_absolute_013/road/turn_delta_013.py","_o15_delta")
    typ=old.exact_helper(repo,"omega_absolute_012/road/typed_incidence_012.py","_o15_typ")
    rt=old.helper_runtime(succ.load_turn(repo),succ,repo,modules)
    layouts=[]
    variants=[]
    n_all=Counter()
    for order in (0,1):
        un,b0,c0=compile_layout(model,order,restricted=False)
        a,b,c=compile_layout(model,order)
        for p in PARTS:
            base=b0[p].raw
            final=b[p].raw
            off=DIR.unpack_from(final)[10]
            changed=[(i,x,y) for i,(x,y) in enumerate(zip(base,final,strict=True)) if x!=y]
            need(len(changed)==1 and all(i>=off and (i-off)%14 in (4,5) and x|y==y
                                     and (x^y).bit_count()==1 for i,x,y in changed),
                 "nonmonotone mutation outside exact local field")
        neg_stock=stock_controls(model,un,b0,c0,old,succ,delta,typ,rt)
        res=stock_controls(model,a,b,c,old,succ,delta,typ,rt)
        need(not neg_stock["forward_nondiagonal"] and {tuple(x) for x in res["forward_nondiagonal"]}==model.denies
             and {tuple(x) for x in res["reverse_nondiagonal"]}=={(h,z,y) for h,y,z in model.denies},
             "independent author scope and stock dispatcher diverged")
        need(len(c["reciprocals"])==2 and all(x["xy_only_matching_candidates"]==2 for x in c["reciprocals"]),
             "fixture no longer contains equal XY/metric/class crossing aliases")
        n_all.update(neg_stock["counts"])
        n_all.update(res["counts"])
        variants.append((a,b,c))
        layouts.append({"order":order,"binding":c,"baseline_page_sha256":c0["page_sha256"],
                        "negative_no_exclusions":neg_stock,"native_compiled_exclusions":res})
    a,b,c=variants[0]
    _, alt, c_alt=variants[1]
    need(c["page_sha256"]!=c_alt["page_sha256"] and
         all(x["A"]["edge"]!=y["A"]["edge"] or x["B"]["edge"]!=y["B"]["edge"]
             for x,y in zip(c["reciprocals"],c_alt["reciprocals"],strict=True)),
         "alternate layout did not move the physical key")
    rejected=negatives(model,a,b,c,alt)
    negative_before_output=True
    if output is not None:
        need(not output.exists() and not output.is_symlink() and output.parent.is_dir(),
             "private output path already exists or parent differs")
        need(output.name.endswith(".NON_DRIVABLE"),"private lab directory requires .NON_DRIVABLE suffix")
        output.mkdir(mode=0o700)
        for p in PARTS:
            (output/f"{p}.NON_DRIVABLE.page").write_bytes(b[p].raw)
        (output/"binding.json").write_bytes(canonical(c))
    return {"schema":RECEIPT,"base_commit":BASE,"release":HOLD,"layouts":layouts,
            "synthetic_source_sha256":model.graph_sha256,"totals":dict(n_all),
            "negative_controls":rejected,"binding":c,"binding_sha256":digest(canonical(c)),
            "compiled_only_decoded_parcels":True,"live_provider_resolved":False,
            "native_route_proven":False,"H26_or_original_used":False,"iso_written":False,
            "traffic_permission_proven":False,"new_gates_promoted":[],
            "written_after_controls_only":negative_before_output,
            "stable_stock_fingerprints":rt.n.stock_fingerprints}


def main():
    pa=ArgumentParser(description=__doc__)
    pa.add_argument("--repo",type=Path,required=True)
    pa.add_argument("--modules",type=Path,required=True)
    pa.add_argument("--private-output",type=Path)
    a=pa.parse_args()
    try:
        report=run(a.repo.resolve(),a.modules.resolve(),a.private_output)
    except (OSError,ValueError,KeyError,IndexError,TypeError,struct.error,subprocess.SubprocessError) as e:
        print("refused: "+str(e),file=sys.stderr)
        return 2
    sys.stdout.buffer.write(canonical(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
