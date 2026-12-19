#!/usr/bin/env python3
"""Compile only directly verified FEA magic/major fields, and replay stock local predicates.

Detached NON_DRIVABLE output only. No region identity, read emulation, or install media.
Use unchanged stock executable code and explicit caller buffers for bounded native tests.
"""
from __future__ import annotations

import argparse
from collections.abc import Iterable
from hashlib import file_digest, sha256
import json
from pathlib import Path
import struct
import sys
from zipfile import ZipFile

BASE = "6c00268ea6423cbab9f8a1bbf7aee814f4fbdb47"
MF002_ARCHIVE_SHA = "65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039"
MF002_MEMBER = "H26-METRIC.NON_DRIVABLE/disabled/DUAL.NON_DRIVABLE.fealab"
MF002_FEA_SHA = "941b99c321d788caa78709790bb93cd1deef668b7cf322aec6d77648d072940d"
MF003_FEA_SHA = "b48a9a4b2ddb55fcab395ec822c7c1e79b21f7accd5b43bcf7980e5e8e15b37f"
ROM_SHA = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
FILENAME = "MF004-FEA-FORMAT-FIELDS-ONLY.NON_DRIVABLE.fealab"
SIG = b"(*$SIEMENS&^)"
MAJOR = b"08"
STR_CUTOFF = 92
TABLE = 100
DESC = struct.Struct(">19I")
CELL = struct.Struct(">IIH")
EXPECTED_LEVELS = [0, 0, 0, 0, 1, 1, 1, 2, 2, 3, 3, 3, 3]
PHYSICAL_NAV_RDATA = 0x8CCD7000 - 0x8C1F0000
HEADER_GLOBAL = 0x011371A0
DESCRIPTOR_RAM = 0x17000000


def need(ok: bool, description: str):
    if not ok:
        raise ValueError(description)


def digest(data: bytes):
    return sha256(data).hexdigest()


def read_pinned(path: Path, pin: str):
    data = path.read_bytes()
    need(digest(data) == pin, f"wrong input: {path.name}")
    return data


def load_mf3(repo: Path):
    root = repo / "research/omega-native-open-blocker-001"
    for name, pin in (
        ("atlas_mf3.py", "050e74ef1280957ab3377ca57044febd09f26e05b7b45f1e33c260e030e039ae"),
        ("native_atlas_mf3.py", "ae95622aee552b2c8070793fbb492b90b5c733f61a28e4873a6c729ca5d9e66d")
    ):
        read_pinned(root / "map_factory_003" / name, pin)
    sys.path[:0] = [str(root / x) for x in ("map_factory_003", "h14b_factory", "h13_factory", "h6_factory")]
    import atlas_mf3
    return atlas_mf3


def archive_fea(archive: Path):
    with archive.open("rb") as f:
        need(file_digest(f, "sha256").hexdigest() == MF002_ARCHIVE_SHA, "wrong frozen MF002 archive")
        f.seek(0)
        with ZipFile(f) as z:
            need(z.namelist().count(MF002_MEMBER) == 1, "missing or duplicate exact FEA member")
            m = z.getinfo(MF002_MEMBER)
            need(m.file_size == 1_750_731, "wrong authored FEA size")
            b = z.read(m)
    need(digest(b) == MF002_FEA_SHA, "wrong exact authored FEA member")
    return b


def rom_format_constants(image: bytes):
    """Resolve stock consumer's literals; not an OEM data-header template."""
    need(digest(image) == ROM_SHA, "wrong addressed ROM")
    p = PHYSICAL_NAV_RDATA + (0x010C02F0 - 0x010B4000)
    q = PHYSICAL_NAV_RDATA + (0x010C0300 - 0x010B4000)
    magic = image[p:p+13]
    major = image[q:q+2]
    need(magic == SIG and major == MAJOR, "unexpected stock format literals")
    return magic, major


def format_overlay(scale_only: bytes, image: bytes):
    """Only the exact immutable MF003 scale overlay is an admitted base."""
    need(digest(scale_only) == MF003_FEA_SHA, "not exact MF003 scale-only FEA")
    need(scale_only[:88] == bytes(88), "baseline FEA metadata not disabled")
    magic, major = rom_format_constants(image)
    revised = bytearray(scale_only)
    revised[:13] = magic
    revised[64:66] = major
    revised = bytes(revised)
    changed = diff_offsets(scale_only, revised)
    need(changed == (*range(13), 64, 65), "unexpected changed format field bytes")
    need(revised[13:64] == bytes(51) and revised[66:88] == bytes(22),
         "opaque or OEM strings materialized")
    need(revised[88:] == scale_only[88:], "author catalogue, payload or descriptor mutated")
    return revised


def diff_offsets(before: bytes, after: bytes):
    need(len(before) == len(after), "unexpected FEA file size change")
    return tuple(i for i, (a, b) in enumerate(zip(before, after, strict=True)) if a != b)


def inspected_catalogue(blob: bytes):
    """Separate offline BE32 directory readback; no native or display claim."""
    need(len(blob) >= TABLE + 4*DESC.size, "FEA mode-3 prefix/descriptor extent")
    layers, max_plain, max_wire = struct.unpack_from(">III", blob, 88)
    need(layers == 4, "unreviewed layout")
    catalogue_hash, payload_hash = sha256(), sha256()
    last = TABLE + layers * DESC.size
    logical_max = physical_max = 0
    summaries = []
    keys_all = []
    for level in range(layers):
        at = TABLE + level * DESC.size
        fields = DESC.unpack_from(blob, at)
        lo_x, lo_y, hi_x, hi_y, dx, dy, nx, ny = struct.unpack_from(">8i", blob, at)
        count, start = fields[9], fields[18]
        need(start == last and 0 < dx and 0 < dy and lo_x < hi_x and lo_y < hi_y
             and 0 < nx <= 6000 and 0 < ny <= 6000 and 0 < nx*ny <= 500_000,
             "invalid reviewed mode-3 level extent")
        need((hi_x - lo_x + dx - 1)//dx == nx and (hi_y - lo_y + dy - 1)//dy == ny,
             "bounds and grid dimensions disagree")
        need(count == (4, 3, 2, 4)[level], "wrong active scale slot count")
        keys = fields[10:10+count]
        keys_all.extend(keys)
        end_dir = start + CELL.size * (nx*ny+1)
        need(end_dir <= len(blob), "short directory")
        raw_directory = blob[start:end_dir]
        catalogue_hash.update(raw_directory)
        rows = iter(CELL.iter_unpack(raw_directory))
        (a, plain, records) = next(rows)
        need(a == end_dir, "first cell not adjacent to directory")
        max_n = max_wire_n = nonempty = geometry_count = 0
        for (b, following_plain, following_records) in rows:
            need(a <= b <= len(blob), "cell offsets not bounded and monotonic")
            if plain == 0:
                need(a == b and records == 0, "malformed empty cell")
            else:
                need(a < b and records > 0, "malformed nonempty cell")
                nonempty += 1
                geometry_count += records
                max_n = max(max_n, plain)
                max_wire_n = max(max_wire_n, b-a)
            a, plain, records = b, following_plain, following_records
        need(plain == records == 0, "malformed terminal directory entry")
        payload_hash.update(blob[end_dir:a])
        last = a
        logical_max = max(logical_max, max_n)
        physical_max = max(physical_max, max_wire_n)
        summaries.append(dict(level=level, directory_start=start, directory_end=end_dir,
                              payload_end=a, grid=[nx, ny], active_scale_keys=list(keys),
                              directory_rows=nx*ny+1, nonempty_cells=nonempty,
                              declared_feature_rows=geometry_count,
                              maximal_logical=max_n, maximal_physical=max_wire_n))
    need(last == len(blob) and (logical_max, physical_max) == (max_plain, max_wire),
         "trailing data or descriptor maxima don't match their catalogues")
    need(len(set(keys_all)) == 13, "duplicate active scale key")
    return dict(mode3_descriptor_start=TABLE, descriptor_count=layers,
                descriptor_stride=DESC.size, declared_catalogue_maxima=[max_plain, max_wire],
                independent_catalogue_maxima=[logical_max, physical_max],
                catalogue_sha256=catalogue_hash.hexdigest(), payload_sha256=payload_hash.hexdigest(),
                verified_contiguous_to_eof=True, levels=summaries)


def build(repo: Path, archive: Path, image: bytes):
    stock = load_mf3(repo)
    fea = archive_fea(archive)
    old, scaled_diffs = stock.compile_overlay(fea, image)
    revised = format_overlay(old, image)
    structure_before = inspected_catalogue(old)
    structure_after = inspected_catalogue(revised)
    need(structure_before == structure_after, "structure drift from MF003")
    return revised, dict(
        schema="mf004-fea-detached-fields-v1", base=BASE,
        inputs_sha256=dict(MF002_archive=MF002_ARCHIVE_SHA, authored_FEA=MF002_FEA_SHA,
                           regenerated_MF003_scale_only=MF003_FEA_SHA, addressed_ROM=ROM_SHA),
        file=FILENAME, bytes=len(revised), sha256=digest(revised),
        emitted_fields=dict(format_magic_offsets=list(range(13)), format_major_offsets=[64, 65],
                            fixed_format_literals_from_stock_comparator_only=True),
        physical_differing_offsets_vs_mf003=diff_offsets(old, revised),
        physical_differing_offsets_vs_mf002=diff_offsets(fea, revised),
        retained_scale_overlay_differing_offsets=scaled_diffs,
        unknown_or_unchecked_metadata_written=False, regions_or_OEM_identity_written=False,
        header_from_oem_file=False, descriptors_catalogues_and_payload_unchanged_since_mf003=True,
        structure=structure_after, native_header_predicates_tested_by_this_command=False,
        native_resource_open=False, renderer_executed=False, installable=False, release="NO_GO")


def allocation_argument(vm, bas, header: bytes):
    """Observe the actual count×76 caller argument at allocator entry; stop before it."""
    projected, _ = bas.header_projection(vm, header)
    count, = struct.unpack_from("<I", projected, 88)
    need(1 <= count <= 8, "unsupported positive fixture count")
    writes = []
    def attach(v):
        v.put(HEADER_GLOBAL, projected)
    vm.run(b"", entry=0x1016f1e, stop_at=0x101eef8, allowed=(0x1016f1e, 0x1016f5a),
           allowed_extra=((bas.CORE, 0x1fe0fff),), abi=dict(r8=bas.STATUS, r9=HEADER_GLOBAL,
                                                          r10=HEADER_GLOBAL+64),
           setup=attach, budget=3500,output_size=0,
           watch=((bas.STATUS, bas.STATUS+4, "status"),), observer=writes.append)
    args = vm.regs()
    need(args["r4"] == DESC.size * count and not any(x["kind"]=="WRITE" for x in writes),
         "unexpected allocation argument or status store")
    return dict(observed_descriptor_count=count, actual_size_argument=args["r4"],
                call_pc="0x1016f58", stopped_before="0x101eef8", allocation_executed=False,
                instructions=vm.steps)


def allocator_tick_boundary(vm, bas, header: bytes):
    """Same caller, allowed to enter stock allocator and real COREDLL thunk."""
    projected, _ = bas.header_projection(vm, header)
    try:
        vm.run(b"",entry=0x1016f1e,stop_at=0x1016f5c,allowed=(0x1016f1e,0x1016f5a),
               allowed_extra=((bas.CORE,0x1fe0fff),(0x101eef8,0x101ef20),(0xffc73c,0xffc832),
                              (0xff87f0,0xff87f6)),
               abi=dict(r8=bas.STATUS,r9=HEADER_GLOBAL,r10=HEADER_GLOBAL+64),
               setup=lambda v:v.put(HEADER_GLOBAL,projected),budget=5000,output_size=0)
    except ValueError as err:
        need(str(err)=="external control transfer fffffde7" and vm.pc==0x1fa8da6,
             "unexpected real stock allocator boundary: "+str(err))
    else:
        raise ValueError("unexpected post-read allocator return in detached runtime")
    return dict(allocator_wrapper_entered=True, before_return_to_caller=True,
                native_method="COREDLL.GetTickCount", native_system_thunk="0x01fa8da4",
                final_native_instruction="0x01fa8da6", unresolved_kernel_token="0xfffffde7",
                iterations_including_unresolved_boundary=vm.steps, allocated_memory_returned=False,
                faked_timer_value=False)


def project_descriptors(vm, bas, blob: bytes):
    """Run unchanged post-read descriptor conversion (no emulation of read or allocation)."""
    n, = struct.unpack_from(">I", blob, 88)
    need(n == 4, "unexpected descriptor count")
    raw = blob[TABLE:TABLE+DESC.size*n]
    expected = struct.pack("<"+"I"*(n*19), *struct.unpack(">"+"I"*(n*19), raw))
    read_write = []
    vm.run(raw, entry=0x101313a, stop_at=0x10132fa, allowed=(0x1013138, 0x10132f8),
           abi=dict(r4=0, r8=n, r9=0x10000000, r11=bas.OUT), output_size=len(raw), budget=4000,
           watch=((0x10000000,0x10000000+len(raw),"input"),(bas.OUT,bas.OUT+len(raw),"output")),
           observer=read_write.append)
    projected = vm.read(bas.OUT, len(raw))
    consumed = set()
    stores = []
    for e in read_write:
        if "input" in e["provenance"] and e["kind"] == "READ":
            consumed.update(range(e["addr"] - 0x10000000, e["addr"] - 0x10000000 + e["size"]))
        if "output" in e["provenance"] and e["kind"] == "WRITE":
            need(e["size"] == 4, "unexpected projected store width")
            stores.append(e["addr"] - bas.OUT)
    need(projected == expected and consumed == set(range(len(raw))) and
         stores == list(range(0,len(raw),4)) and vm.regs()["r0"] == 0,
         "stock descriptor projection differs from wire structure")
    return projected, dict(native_input_bytes_read=len(consumed), native_BE32_to_LE32_stores=len(stores),
                           projected_sha256=digest(projected), wire_sha256=digest(raw),
                           instructions=vm.steps, exact_independent_projection=True,
                           file_read_executed=False, allocation_executed=False)


def from_projected_select(vm, bas, projected: bytes):
    """Supply descriptor bytes emitted by the exact stock projection, not host-swapped rows."""
    need(len(projected) == 4*DESC.size, "wrong native projected buffer")
    profiles = []
    for profile in range(3):
        vm.run(b"", entry=0x100ac2c, allowed=(0x100ac2c,0x100ac98),
               abi={"r4":profile},budget=120,output_size=0)
        table_state=vm.mem.copy()
        row=[]
        for slot in range(13):
            def inputs(v):
                v.mem.update(table_state)
                v.put(HEADER_GLOBAL+88,struct.pack("<I",4))
                v.put(0x1137200,struct.pack("<I",DESCRIPTOR_RAM))
                v.put(DESCRIPTOR_RAM,projected)
            vm.run(b"", entry=0x1016f80, allowed=(0x1016f80,0x1016fd8),
                   allowed_extra=((0x10178dc,0x10178f8),(0xff8910,0xff8914),(bas.CORE,0x1fe0fff)),
                   abi=dict(r4=slot),setup=inputs,budget=5000,output_size=0)
            val=vm.regs()["r0"]
            row.append(val if val<4 else None)
        profiles.append(row)
    return dict(profiles=profiles, valid_mappings=sum(v is not None for p in profiles for v in p),
                independent_allocator_or_open_executed=False, input="stock descriptor projection in caller buffer")


def parse_originals(tokens: Iterable[str]):
    editions = {}
    for token in tokens:
        k, eq, p = token.partition("=")
        need(eq == "=" and k in ("7178", "7182", "7183", "7184", "7185", "7186", "7187", "7188")
             and k not in editions and p, "use reviewed original IDs as ID=ISO, no duplicates")
        editions[k] = Path(p)
    need(bool(editions), "need at least one original positive control")
    return editions


def probe(repo: Path, archive: Path, modules: Path, image: bytes, original_paths):
    m = load_mf3(repo)
    import native_atlas_mf3 as bas
    from taxonomy import from_iso, ISOS
    from pypcode import __version__ as engine
    need(engine=="3.3.3", "native interpreter version is not pinned")
    f0 = archive_fea(archive)
    f3,_ = m.compile_overlay(f0,image)
    f4, writer = build(repo,archive,image)
    vm, _ = bas.runtime(repo,modules)

    magic, major = rom_format_constants(image)
    header = f4[:STR_CUTOFF]
    def replace(start, b):
        t = bytearray(header)
        t[start:start+len(b)] = b
        return bytes(t)
    # In-memory-only syntax controls on our own authored header. No output file for any control.
    fixtures = (
        ("mf002_disabled", f0[:STR_CUTOFF], "MAGIC_MISMATCH"),
        ("mf003_scale_only", f3[:STR_CUTOFF], "MAGIC_MISMATCH"),
        ("authored_stock_format_fields", header, "BOTH_LOCAL_CHECKS_PASSED_NOT_ALLOCATED"),
        ("authored_format_major_missing", replace(64,b"\0\0"),"MAJOR_FIELD_MISMATCH"),
        ("authored_format_major_other", replace(64,b"09"),"MAJOR_FIELD_MISMATCH"),
        ("authored_magic_missing", replace(0,bytes(13)), "MAGIC_MISMATCH"),
        ("authored_magic_last_byte_other", replace(12,b"X"), "MAGIC_MISMATCH"),
        ("authored_after_magic_tail_memory_only", replace(13,b"X"), "BOTH_LOCAL_CHECKS_PASSED_NOT_ALLOCATED"),
        ("authored_minor_different_memory_only", replace(66,b".99\0"), "BOTH_LOCAL_CHECKS_PASSED_NOT_ALLOCATED"),
    )
    observed={}
    for k,b,want in fixtures:
        result=bas.header_gate(vm,b)
        need(result["decision"] == want,"local stock header predicate differs: "+k)
        observed[k]=result
    need(observed["authored_stock_format_fields"]["observed_caller_header_read_offsets"] ==
         list(range(13))+[64,65], "stock header predicate reads changed")
    common_header_hash = sha256()
    editions={}
    for k,path in sorted(original_paths.items()):
        raw = from_iso(k,path)
        need(raw.startswith(magic) and raw[64:66]==major, "original format mismatch " + k)
        o = bas.header_gate(vm,raw[:STR_CUTOFF])
        need(o["decision"]=="BOTH_LOCAL_CHECKS_PASSED_NOT_ALLOCATED","bad original local probe")
        projected,d = project_descriptors(vm,bas,raw)
        result = from_projected_select(vm,bas,projected)
        need(result["profiles"]==[EXPECTED_LEVELS]*3,"bad original native scale selection")
        common_header_hash.update(raw[:STR_CUTOFF])
        structure = inspected_catalogue(raw)
        projection_arg=allocation_argument(vm,bas,raw[:STR_CUTOFF])
        editions[k]=dict(iso_sha256=ISOS[k],fea_sha256=digest(raw),fea_bytes=len(raw),
                         header=o,descriptor_projection=d,
                         descriptor_allocation_boundary=projection_arg,
                         allocator_cold_timer_boundary=allocator_tick_boundary(vm,bas,raw[:STR_CUTOFF]),
                         observed_format_version=raw[64:80].split(b"\0")[0].decode("ascii"),
                         common_prefix_92_sha256=digest(raw[:STR_CUTOFF]),
                         mode3_structure=structure,
                         native_scale_selector=result)

    projections={}
    for k,f in (("mf002_disabled",f0),("mf003_scale_only",f3),("authored_stock_format_fields",f4)):
        projected,dr=project_descriptors(vm,bas,f)
        r=from_projected_select(vm,bas,projected)
        want = [[None]*13]*3 if k == "mf002_disabled" else [EXPECTED_LEVELS]*3
        need(r["profiles"]==want, "author native scale map differs " + k)
        projections[k]=dict(projection=dr,selector=r)
    need(projections["mf003_scale_only"]==projections["authored_stock_format_fields"], "format fields changed native descriptor projection")
    timer_boundary = allocator_tick_boundary(vm,bas,header)
    need(all(row["allocator_cold_timer_boundary"]==timer_boundary for row in editions.values()),
         "authored post-header allocator diverged from original controls")
    return dict(
        schema="mf004-fea-pinned-stock-local-format-probe-v1", base=BASE, engine=engine,
        magic_and_major_from_immutable_comparison_literals=dict(
            magic_ROM_location="0x10c02f0",magic_compare_pc="0x1016f26",magic_fixed_count=13,
            major_ROM_location="0x10c0300",major_compare_pc="0x1016f3c",major_fixed_count=2,
            determinant="direct format magic & major byte comparisons only; no payload, digest or authenticity verification at these two branches",
            entire_acceptance_chain_assessed=False),
        editions=editions, original_concatenated_prefix_hash=common_header_hash.hexdigest(),
        original_distinct_prefixes_92=len({c["common_prefix_92_sha256"] for c in editions.values()}),
        authored_header_controls=observed, writer=writer,
        authored_descriptor_allocation_boundary=allocation_argument(vm,bas,header),
        authored_descriptors_and_scale_selector=projections,
        authored_allocator_cold_timer_boundary=timer_boundary,
        archived_cold_pre_read_fea_boundary=bas.cold_init(vm),
        native_post_read_header_predicates_executed=True, native_mode3_descriptor_projection_executed=True,
        provider_or_file_read_executed=False, actual_allocation_completed=False,
        region_registration=False, native_resource_open=False, native_frame=False, installable=False,
        native_procedure_behavior_faked=False, release="NO_GO")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    actions=p.add_subparsers(dest="action",required=True)
    for label in ("build","probe"):
        s=actions.add_parser(label)
        for field in ("repo","transaction-zip","addressed-rom"):
            s.add_argument("--"+field, type=Path, required=True)
        if label=="build":
            s.add_argument("--output-directory",type=Path,help="optional existing directory, exclusively create detached lab file")
        else:
            s.add_argument("--modules",type=Path,required=True)
            s.add_argument("--original",action="append",required=True,metavar="ID=ISO")
    a=p.parse_args()
    image=read_pinned(a.addressed_rom,ROM_SHA)
    if a.action=="build":
        content,result=build(a.repo,a.transaction_zip,image)
        if a.output_directory is not None:
            with (a.output_directory/FILENAME).open("xb") as out:
                out.write(content)
    else:
        result=probe(a.repo,a.transaction_zip,a.modules,image,parse_originals(a.original))
    print(json.dumps(result,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
