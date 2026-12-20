#!/usr/bin/env python3
"""Build complete *disabled* author IOF/IL ZIP1 experiments, not an OEM edition.

The same two 014 fictional S4 parcels are bound to new RD/TYP label evidence.
No original common prefix is used; stock observations are bounded numerical
leaves and do not represent a file open, a route, or a release criterion.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys

BASE = "7ca5eeff19c899cbe3550819282d80dbee7473d6"
TREE = Path("research/omega-native-open-blocker-001")
OLD_RES = TREE / "omega_absolute_014/resources"
SCHEMA = "omega015-fictional-corners-physical-v1"
SUFFIX = ".NON_DRIVABLE.corners"
H0 = 84
H = 94
RD, TYP, IOF, IL = "RD", "TYP", "IOF", "IL"
ROLES = (RD, TYP, IOF, IL)
TYPE = {RD:4, TYP:1, IOF:21, IL:20}
FILES = {RD:"RD.NON_DRIVABLE.logical", TYP:"TYP.NON_DRIVABLE.zip1",
         IOF:"IOF.NON_DRIVABLE.zip1", IL:"IL.NON_DRIVABLE.zip1"}
HARD_LIMIT = 48 * 2**20
FENCE = b"NON-DRIVABLE"
ORIGINAL = "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"
MAP_GRAPH = "e383f2632da3bf69786953556f298ff09d8fb134a053806a494efd6eb0cb23a6"
PINS = {
    "s8_evidence_014": (OLD_RES / "s8_evidence_014.py", "51144df8c3f29fc88d5c1373a0db1e53d7b71ddb8b1371af7952e9981ccfd232"),
    "corners_wire_014": (OLD_RES / "corners_wire_014.py", "90688130d72eb75a762a36f87d1b3b29329f14c57c1f1678b47474eb679a62a8"),
    "pdx_pack_010": (TREE / "omega_absolute_010/address-resources/pdx_pack_010.py", "77239095364f650e7ddd299291f2eccd7ae0591edffaa4bbbd8a197df1401d16"),
    "audit": (Path("research/omega-armageddon/iof/audit.py"), "38d3a924b54cc22495b7de09e9abd5f73265864ef6f65261fe57541779898bbd"),
    "header_pair": (Path("research/omega-armageddon/iof/header_pair.py"), "2254f482da1543a18bed54dd2707b4e01fbf4f3faf8b0fffa97b2702196e10c7"),
    "native_boundaries": (TREE / "h20_media/native_boundaries.py", "5ce358f6cb1fffef1da29c9236d561ef458416b0b32d90a24069e0a4c625dbcb"),
    "bitstream": (TREE / "h21_process/bitstream.py", "df1bc3d157ae62fda1d4f306499c2e22e251672dc8d40a62188f14b5a47657ca"),
    "graph_scope": (TREE / "h21_process/graph_scope.py", "d31b5c69bf163c2a3c6d8e280cb89ba7e56c43bacde0e19af023118716ad0a33"),
    "author_bitstream": (TREE / "h22_process/author_bitstream.py", "bda62747dc5d3762126f6b7f8ef51e3af70f71d52b1b603aabacedb45fdc7b86"),
    "native_header_projection": (TREE / "genesis_001/native_header_projection.py", "6c9df85cf273860e882eecfb2056e13dec188a1831ab47072ef9ecb1b0a0ab18"),
}
IHEAD = struct.Struct("<HII")


def need(condition, why):
    if not condition:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def dump(x):
    return (json.dumps(x, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")


def exact(repo):
    revision = subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), "rev-parse", "HEAD"], timeout=12).decode().strip()
    need(revision == BASE, "require exact 014 worktree")


def load(repo, name):
    p, pin = PINS[name]
    p = repo / p
    data = p.read_bytes()
    need(sha(data) == pin, "wrong exact helper: " + name)
    spec = importlib.util.spec_from_file_location(name, p)
    obj = importlib.util.module_from_spec(spec)
    sys.modules[name] = obj
    exec(compile(data, str(p), "exec"), vars(obj))
    return obj


def wrap(label, limit):
    x = label.encode("ascii")
    need(len(x) < limit and b"\0" not in x, "slot must include a terminator")
    return x.ljust(limit, b"\0")


def fixed(text, width):
    # An exact-width array may have no NUL; older independent reader
    # intentionally limits the substring to its parent record's extent.
    data = text.encode("ascii")
    need(len(data) <= width and b"\0" not in data, "street or type outside fixed slot")
    return data.ljust(width, b"\0")


def legal_labels(doc):
    suffixes = []
    for i, row in enumerate(doc["roads"]):
        need(row["rd"] == i, "unordered RD domain")
        fixed(row["stem"], 36)
        fixed(row["suffix"], 41)
        if row["suffix"] not in suffixes:
            suffixes.append(row["suffix"])
    return suffixes


def fixture(cw):
    doc = cw.fixture()
    # Road 3 in 014 deliberately used an overwidth RD stem. Do not silently
    # split/truncate that street as an inference. Declare a new fictional 015
    # owner label pair without changing geometry, head, target or order.
    need(len(doc["roads"][3]["stem"]) > 36, "control stem must exceed the RD field")
    doc["roads"][3] = {"rd":3, "stem":"DIRECTORY NAME FITS THIS ROAD TABLE", "suffix":"SECONDARY PROMENADE"}
    return doc


def graph_binding(s, pages):
    # Exact 014 bound graph: insertion-ordered original named synthetic parcels.
    return sha(s.pretty([[p, sha(body)] for p, body in pages.items()]))


def coords(page):
    start, count, end = struct.unpack_from("<HHH", page)
    need(start == 46 and 1 <= count <= 10 and end - start == 10*count, "fixture must be a full absolute S0 table")
    rows = tuple(struct.iter_unpack("<Hii", page[start:end]))
    need(len(rows) == count and all(mark == 0 for mark,_,_ in rows), "non-absolute fictional S0 point")
    return tuple((x,y) for _, x, y in rows)


def position(pages):
    double = {p:coords(raw) for p, raw in pages.items()}
    def at(p, i):
        if p not in double or not 0 <= i < len(double[p]):
            return None
        k,n = struct.unpack_from("<HH", pages[p], 16)
        if n != len(double[p]) or not 1 <= (pages[p][k+10*i] & 15) <= 4:
            return None
        return double[p][i]
    return at


def prefix(graph, label_revision):
    # Own, deliberately incompatible strings: this is format evidence, not
    # claiming any OEM identity, version, signature or registration. The full
    # SHA binds the transaction manifest, not this shortened visible tag.
    need(len(graph) == len(label_revision) == 64, "missing synthetic graph evidence")
    atoms = (FENCE.decode(), "FICT-CORNERS", "G" + graph[:13],
             "E" + sha((graph + label_revision).encode())[:13], "NO-OEM-VERSION")
    return b"".join(wrap(a,16) for a in atoms) + bytes(4)


def logical(prefix_bytes, role, count, body):
    need(len(prefix_bytes) == H0 and 0 < count <= 0xffff and bool(body), "wrong experimental header scope")
    size = H + len(body) if role in (RD,TYP) else len(body)
    return prefix_bytes + IHEAD.pack(TYPE[role], count, size) + body


def build_names(doc, common, pages):
    suffixes = legal_labels(doc)
    # Select a conservative, explicit synthetic RD bounding box from all the
    # actual incident physical positions in this tiny exact graph. No raw OEM
    # metadata and no geographic inference of intersecting street membership.
    xy = [q for page in pages.values() for q in coords(page)]
    lo = [min(a[i] for a in xy) for i in (0,1)]
    hi = [max(a[i] for a in xy) for i in (0,1)]
    rd = bytearray()
    for row in doc["roads"]:
        fields = bytearray(60)
        struct.pack_into("<H",fields,5,suffixes.index(row["suffix"]))
        struct.pack_into("<4i",fields,8,*lo,hi[0]-lo[0],hi[1]-lo[1])
        fields[24:] = fixed(row["stem"],36)
        rd += fields
    ty = b"".join(bytes(13)+fixed(x,41) for x in suffixes)
    return logical(common,RD,len(doc["roads"]),bytes(rd)), logical(common,TYP,len(suffixes),ty)


def physical(logicals, pack):
    return {role:blob if role == RD else pack(blob) for role,blob in logicals.items()}


def readback(phy, coherence, hp, audit, pages, expected_prefix, expected, cw):
    need(set(phy) == set(ROLES), "missing paired physical resource")
    read = {}
    pages_by_role = {}
    for role, blob in phy.items():
        if role == RD:
            raw, chunks = blob, 0
        else:
            raw, chunks = coherence.zip1(blob, author=True)
        need(len(raw) >= H and raw[:H0] == expected_prefix and raw[:len(FENCE)+1] == FENCE+b"\0",
             "foreign disabled edition or incorrect common-header evidence")
        k,n,extent = IHEAD.unpack_from(raw,H0)
        need(k == TYPE[role] and n > 0 and extent == (len(raw) if role in (RD,TYP) else len(raw)-H),
             "role, row count or declared physical extent disagreement")
        pages_by_role[role] = chunks
        read[role] = raw
    types = int.from_bytes(read[TYP][86:90],"little")
    need(len(read[TYP]) == H+54*types, "TYP count is not physical extent")
    at = position(pages)
    need(hp.verify_pair(*(read[r] for r in ROLES),at) == (len(expected),len(expected),sum(map(len,expected.values()))),
         "independent resource-family reader rejected paired directory")
    visited = []
    audit.audit(*(read[r] for r in ROLES),at,observe=lambda o,t,h:visited.append((o,t,h)))
    rows = [(o,t,h) for o,x in expected.items() for t,h,_ in x]
    need(visited == rows,"valid-shaped row is not the attested directed head")
    restored = cw.read_bodies(read[IOF][H:],read[IL][H:],len(expected))
    need(restored == expected,"exact label sequence or typed physical head changed")
    for p,ts in restored.items():
        for t,h,_ in ts:
            need({p,t} <= cw.supports(pages,h),"physical S4 no longer supports residents")
    return read, pages_by_role


def oracle_original(iso, repo, c, hp):
    fd = os.open(iso, os.O_RDONLY | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0))
    with os.fdopen(fd,"rb") as f:
        start = os.fstat(f.fileno())
        need(stat.S_ISREG(start.st_mode) and start.st_size == 281085952, "original BeNeLux size")
        need(hashlib.file_digest(f,"sha256").hexdigest() == ORIGINAL, "unapproved original BeNeLux data")
        h = c.helpers(repo)
        directory = c.directories(f,h,start.st_size)
        result = {}
        n_pages = {}
        for role in (*ROLES,"MP0"):
            hit = [v for k,v in directory.items() if k.endswith("." + role)]
            need(len(hit)==1 and not hit[0][2] and 114 <= hit[0][1] <= (100*2**20 if role == "MP0" else HARD_LIMIT),
                 "missing unique original role")
            off, extent, _ = hit[0]
            area = h.at(f,off,114 if role=="MP0" else extent,start.st_size)
            if role in (RD,"MP0"):
                raw,n_pages[role] = area,0
            else:
                raw,n_pages[role] = c.zip1(area)
            result[role]=raw
        end=os.fstat(f.fileno())
        need((start.st_size,start.st_mtime_ns,start.st_ctime_ns)==(end.st_size,end.st_mtime_ns,end.st_ctime_ns),
             "original changed during read")
    need(len({result[k][:H0] for k in ROLES})==1 and result[RD][48:64]==result["MP0"][48:64]
         and result[RD][:len(FENCE)+1] != FENCE+b"\0", "independent original common-domain control")
    owners, il_count=hp.header_checks(result[RD],result[IOF],result[IL])
    out={
        "original_sha256":ORIGINAL, "common_84_equal_among_ROLES":True,
        "same_edition_slot_with_mp0":True,
        "prefix_copied_to_author":False, "typed_headers":{}, "owners":owners, "il_rows":il_count,
    }
    for role in ROLES:
        k,n,q=IHEAD.unpack_from(result[role],H0)
        need(k==TYPE[role] and q==(len(result[role]) if role in (RD,TYP) else len(result[role])-H),
             "read-only original typed length")
        out["typed_headers"][role]={"kind":k,"rows":n,"declared_extent":q,"zip1_pages":n_pages[role]}
    return out


# Exact, read-only runtime sections; GENESIS 001 materializes bytes only.
# Sizes and relative VAs are read from the pinned addressed ROM's O32 entries
# at documentation time. No system register, provider or allocator state.
SECTIONS = (
    ("NavigationRem.dll",0,0xfd1000,929724,"91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9"),
    ("NavigationRem.dll",1,0x10b4000,140842,"87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751"),
    ("NavigationRem.dll",2,0x10d7000,497977,"f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3"),
    ("NavigationRem.dll",3,0x1151000,32440,"781947e5f45fc07a307c58e4a4396a7121636fbc0bb049bb02abf2e0607201f6"),
    ("NavigationRem.dll",4,0x1159000,37540,"5783369285e91b1c73b0ae0efd7e9b6aa220832ac0551f8e162458a3e10115db"),
    ("coredll.dll",0,0x1fa1000,259545,"9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f"),
    ("coredll.dll",1,0x1fe1000,420,"9402bb655bc3b7331a00f1219ef647565bbe517c74aa0e41026885785867d1cd"),
    ("coredll.dll",2,0x1fe2000,8280,"eca6e42cb69ab3705874b6d84bcef949c0fb739e54f8e0529492d49332e4c465"),
    ("coredll.dll",3,0x1fe5000,93700,"c9dcc1a0f3f889d9c46a970b27bf280ba39edfc0f358911429d77c78d6d15a72"),
)


def stock_vm(repo,modules):
    helper=load(repo,"native_header_projection")
    vm=repo/TREE/"one_road"
    helper.pin(vm/"s4_field_291.py",helper.VM_SHA)
    sys.path.insert(0,str(vm.resolve()))
    from s4_field_291 import VM, OUT, STACK
    maps=[]
    for name,idx,a,n,h in SECTIONS:
        raw=helper.pin(modules/name/f"section_{idx}.bin",h)
        need(0<len(raw)<=n,"bad original section extent")
        maps.append((a,raw.ljust(n,bytes(1))))
    class Isolated(VM):
        def put(self,a,raw):
            need(all(a+len(raw)<=v or a>=v+len(b) for v,b in maps),"write to a read-only original section")
            return super().put(a,raw)
        def read(self,a,n):
            for v,b in maps:
                if v<=a<=v+len(b)-n:
                    return b[a-v:a-v+n]
            return super().read(a,n)
    def make():
        vm=Isolated(maps[0][1])
        vm.base=maps[0][0]
        return vm
    return make,OUT,STACK


def stock_zip_pages(repo,modules,packed,oracle):
    # Start only with compressed members picked out of the authored physical
    # ZIP1 directory (all are exactly one block in this fixture). The ordinary
    # stock raw DEFLATE leaf, not the host ZIP1 decoder, produces these bytes.
    load(repo,"native_boundaries")
    load(repo,"bitstream")
    load(repo,"graph_scope")
    codec=load(repo,"author_bitstream")
    make,out,stack=stock_vm(repo,modules)
    decoded={RD:packed[RD]}
    reports={}
    for role in (TYP,IOF,IL):
        tag,page,size,span,lo,hi=struct.unpack_from("<4s5I",packed[role])
        need(tag==b"zip"+bytes((1,)) and page==3072 and H<=size<page and lo==24 and
             lo+span==hi==len(packed[role]) and span<size,"not one actual compressed authored ZIP1 page")
        wire=packed[role][lo:hi]
        captured=[]
        def instance():
            v=make()
            orig=v.run
            def trace(blob,**params):
                ret=orig(blob,**params)
                if params.get("entry") == 0x10aceac:
                    n=struct.unpack("<I",v.read(0x16000014,4))[0]
                    need(0<=n<=len(ret[0]),"invalid actual decompression output count")
                    captured.append(ret[0][:n])
                return ret
            v.run=trace
            return v
        receipt=codec.unpack_zmember(instance,out,stack,wire,size)
        exact=b"".join(captured)
        need(exact==oracle[role] and len(captured)==len(receipt["blocks"])
             and receipt["output_sha256"]==sha(exact),"stock compressed bytes differ from independent reader")
        reports[role]=dict(packed_member_sha256=sha(wire),logical_sha256=sha(exact),
                           stock_output_bytes=len(exact),block_count=len(captured))
        decoded[role]=exact
    return decoded,reports


def stock_numeric(repo, modules, read):
    # The stock numerical projection only: never feed common prefix or call
    # any provider, identity or registration check. OUT padding untouched.
    s=load(repo,"native_header_projection")
    code=s.pin(modules/"NavigationRem.dll/section_0.bin",s.MODULES[(0xfd1000,"NavigationRem.dll",0)])
    d=repo/TREE/"one_road"
    s.pin(d/"s4_field_291.py",s.VM_SHA)
    sys.path.insert(0,str(d.resolve()))
    from s4_field_291 import VM, NODE, OUT
    rows={}
    for r in ROLES:
        v=VM(code)
        v.base=0xfd1000
        source=read[r][80:H]
        data,_=v.run(source,entry=0x1012602,stop_at=0x101267c,
                     allowed=(0x1012602,0x101267a),abi={"r8":OUT,"r9":NODE},
                     budget=200,output_size=96)
        expect=struct.unpack("<IHII",source)
        got=tuple(struct.unpack_from(f,data,j)[0] for f,j in (("<I",80),("<H",84),("<I",88),("<I",92)))
        need(expect==got,"stock numeric projection differed")
        rows[r]={"values":got,"instructions":v.steps}
    return rows


def refused(fn):
    try:
        fn()
    except (ValueError, OverflowError, struct.error):
        return True
    raise ValueError("negative unexpectedly accepted")


def run(repo, modules, iso):
    exact(repo)
    s=load(repo,"s8_evidence_014")
    cw=load(repo,"corners_wire_014")
    pkg=load(repo,"pdx_pack_010")
    c=pkg.helper(repo, "coherence")
    au=load(repo,"audit")
    hp=load(repo,"header_pair")
    original=oracle_original(iso,repo,c,hp)
    negative={"old_014_overwidth_RD_stem_refused":refused(lambda:legal_labels(cw.fixture()))}
    doc=fixture(cw)
    author, layout=s.frozen(repo)
    pages, known=cw.local_pages(doc,author,layout)
    graph=graph_binding(s,pages)
    need(graph==MAP_GRAPH,"synthetic physical graph lineage changed")
    revision=sha(dump(doc["roads"]))
    common=prefix(graph, revision)
    rd,typ=build_names(doc,common,pages)
    b_io,b_il,expected=cw.compile_bodies(doc,pages,known)
    logs={RD:rd,TYP:typ,IOF:logical(common,IOF,len(expected),b_io),
          IL:logical(common,IL,sum(map(len,expected.values())),b_il)}
    phy=physical(logs,pkg.pack_zip1)
    read,np=readback(phy,c,hp,au,pages,common,expected,cw)
    need(read==logs,"independent physical decompression altered authored bytes")

    def altered(role,offset,delta):
        x=bytearray(read[role])
        x[offset:offset+len(delta)]=delta
        y=dict(phy)
        y[role]=bytes(x) if role==RD else pkg.pack_zip1(bytes(x))
        return lambda:readback(y,c,hp,au,pages,common,expected,cw)

    wrong_prefix=prefix(graph,sha(b"different fictional label revision"))
    need(wrong_prefix!=common,"foreign negative did not change lineage")
    negative["other_graph_revision_IL_refused"]=refused(altered(IL,0,wrong_prefix))
    negative["wrong_IL_role_refused"]=refused(altered(IL,84,struct.pack("<H",21)))
    negative["one_byte_IL_pointer_shift_refused"]=refused(altered(IOF,94,struct.pack("<I",95)))
    negative["IOF_count_refused"]=refused(altered(IOF,86,struct.pack("<I",5)))
    negative["IL_count_refused"]=refused(altered(IL,86,struct.pack("<I",7)))
    negative["TYP_count_refused"]=refused(altered(TYP,86,struct.pack("<I",1)))
    negative["RD_label_substitution_refused"]=refused(altered(RD,94+60*2+24,b"Y"))
    # Geometrically legal alternate containing both streets, but not the
    # supplied directed evidence for owner 0 -> destination 2.
    negative["valid_shaped_other_S4_refused"]=refused(altered(IL,98,struct.pack("<I",known["station"])))
    damaged=dict(phy)
    damaged[IL]=phy[IL][:-1]
    negative["ZIP1_truncation_refused"]=refused(lambda:readback(damaged,c,hp,au,pages,common,expected,cw))
    damaged=dict(phy)
    damaged[IOF]=phy[IOF][:20]+struct.pack("<I",len(phy[IOF])-1)+phy[IOF][24:]
    negative["ZIP1_bad_end_refused"]=refused(lambda:readback(damaged,c,hp,au,pages,common,expected,cw))
    need(all(negative.values()),"unexpected negative")
    stock_data,n_zip=stock_zip_pages(repo,modules,phy,read)
    n_rows=cw.native(repo,modules,stock_data[IOF][H:],stock_data[IL][H:],expected)
    n_head=stock_numeric(repo,modules,stock_data)
    artifacts={FILES[r]:phy[r] for r in ROLES}
    artifacts.update({f"PARCEL-{k}.NON_DRIVABLE.page":v for k,v in sorted(pages.items())})
    report=dict(schema=SCHEMA,base_commit=BASE,status="BLOCKER 001 / NO_GO",
                output_profiles="whole typed logical/physical disabled resource experiments; common prefix is non-OEM",
                fictional_graph_sha256=graph, authored_label_revision_sha256=revision,
                common_not_oem_sha256=sha(common), source_is_fictional=True,
                files={k:{"sha256":sha(v),"bytes":len(v)} for k,v in artifacts.items()},
                resources={r:{"count":IHEAD.unpack_from(read[r],H0)[1],"logical_bytes":len(read[r]),
                            "logical_sha256":sha(read[r]),"physical_bytes":len(phy[r]),
                            "type":TYPE[r],"zip1_pages":np[r]} for r in ROLES},
                independently_decoded_lists={str(k):[[t,h,x.decode("ascii")] for t,h,x in v] for k,v in expected.items()},
                negative_controls=negative, original_readonly_control=original,
                stock_deflate=n_zip, stock_numeric_headers=n_head, stock_rows=n_rows,
                novel_real_H26_outputs=0, modified_H26=False, file_open_executed=False,
                installed_resource=False, original_prefix_reused=False, original_edition_identity_proven=False,
                author_pdx_emitted=False, implicit_iof_emitted=False, zone_emitted=False,
                iso_created=False, accepted_gates=[])
    return artifacts, dump(report)


def save(out,files,receipt):
    need(out.name.endswith(SUFFIX) and out.parent.is_dir() and not out.exists() and not out.is_symlink(),
         "require fresh " + SUFFIX + " output")
    out.mkdir(mode=0o700)
    names={**files,"RECEIPT.json":receipt}
    try:
        for k,v in names.items():
            with (out/k).open("xb") as f:
                f.write(v)
        need(all((out/k).read_bytes()==v for k,v in names.items()),"readback byte mismatch")
    except BaseException:
        for k in names:
            (out/k).unlink(missing_ok=True)
        out.rmdir()
        raise


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for k in ("repo","modules","original","out"):
        ap.add_argument("--"+k,type=Path,required=True)
    a=ap.parse_args()
    try:
        need(a.out.name.endswith(SUFFIX) and a.out.parent.is_dir() and not a.out.exists() and not a.out.is_symlink(),
             "require fresh " + SUFFIX + " output")
        files,receipt=run(a.repo,a.modules,a.original)
        save(a.out,files,receipt)
    except (ValueError,OSError,subprocess.SubprocessError,struct.error) as e:
        ap.exit(2,"refused: "+str(e)+"\n")
    sys.stdout.buffer.write(receipt)


if __name__=="__main__":
    main()

