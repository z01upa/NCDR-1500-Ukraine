"""Trace stock pre-I/O boundaries; never form a live service, mount or handle.

Original image extents and detached author hashes are independent host-side
identity checks. The only path data that enters a VM is a caller-owned string;
no result, worker, thread, process, device, sector, or file object is supplied.
"""
from __future__ import annotations

import argparse
from hashlib import file_digest, sha256
from importlib.metadata import version
import json
from pathlib import Path
import runpy
from struct import pack, unpack_from
import sys

BASE = "6c00268ea6423cbab9f8a1bbf7aee814f4fbdb47"
ROM = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
MF2 = "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
MANIFEST = "da83ee8195e3510ac8f374c09edd9a07cd355c036c3f589c86c69cbb80afd1ad"
LEGACY = {
    "geometry_breakthrough/module_recovery_v13/recover_modules.py":
        "90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b",
    "omega-native-open-blocker-001/genesis_002/filesys.lifecycle.py":
        "b8843cd0b354fa57417512409454134ddf9bb3668d8d45eff6e3a0cd55b8fe93",
    "omega-native-open-blocker-001/genesis_001/resource_paths.py":
        "730214fa93d4a26ebbfff2da1a57fa522d62ed884275460e0035c774f48abe65",
    "omega-native-open-blocker-001/genesis_001/registration_cut.py":
        "fa56f409ba828a056b63308bc2afcf41b887421cf315735be8a51d13a99c8525",
    "omega-native-open-blocker-001/one_road/s4_field_291.py":
        "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8",
}
ISOS = {
    "7184": ("0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd", "BNLZ.MP0"),
    "7188": ("295d5c512eaba4dc8650abe24077bb3281fa0c15d7fd9ddb8f9d7ffa3d5263fb", "UKZ.MP0"),
}
PATH = 0x16000000
MODE = PATH + 512
TID = 0x5808
READY = 0x8764B4
DRIVE = 0x912E00
REFS = 0x1138EF4
FOPEN = 0x1FC09E0
CTYPE = 0x1FAD5D8
CREATE = 0x1FA8A74
FILESYS = 0x124E8
CDFS = 0x873F90
NMOUNT = 0x87419C
PVD = 0x862CC0
ACTIVATE = 0xFFB564
CRT_SYNC = 0x1FA9A04
NAV_SYNC = 0xFFC68A
DIGEST_PCS = {
    "malloc": 0x1FCB054, "LocalAlloc": 0x1FB083C, "HeapAlloc": 0x1FB0A8C,
    "EnterCriticalSection": 0x1FA99F8, "MultiByteToWideChar": CTYPE,
    "CreateFileW": CREATE, "GetCallerProcess": 0x1FA9024, "NKDbgPrintfW": 0x1FA8E04,
    "SetLastError": 0x1FA8CD4, "wcscmp": 0x1FC54C4,
}
CDFS_BRANCHES = {
    "volume_name_command": 0x873FDA, "volume_info_command": 0x874118,
    "clear_cache_command": 0x87417E, "ordinary_name": 0x874190,
    "no_initialized_iso9660": NMOUNT, "ready_fs_path": 0x8741AA,
}


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def dig(data):
    return sha256(data).hexdigest()


def fdig(path):
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def hx(n):
    return f"0x{n:08X}"


def pinned(path, wanted):
    need(fdig(path) == wanted, f"source pin mismatch: {path.name}")


def rom_modules(repo, decoded, restored):
    research = repo / "research"
    for name, expected in LEGACY.items():
        pinned(research / name, expected)
    need(version("pypcode") == "3.3.3", "PyPcode version")
    sym = {}
    for tag, tail in (("module_parser", "recover_modules.py"), ("modules", "filesys.lifecycle.py"),
                      ("vm", "s4_field_291.py"), ("iso", "resource_paths.py"),
                      ("registration", "registration_cut.py")):
        rel = next(i for i in LEGACY if i.endswith("/" + tail))
        sym[tag] = runpy.run_path(str(research / rel))
    parser = sym["module_parser"]
    m = parser["Image"](decoded)
    need(dig(m.b) == ROM, "addressed ROM SHA")
    toc = next(x for x in m.meta["rom_candidates"] if x["romhdr_va"] == 0x8D2F66CC)
    need(m.read(toc["signature_va"], 4) == b"ECEC" and toc["nummods"] == 154, "stock ROMHDR")
    D = sym["modules"]["Module"]
    mods = {n: D(m, toc, n, parser["ce_blocks"])
            for n in ("cdfs.dll", "coredll.dll", "fsdmgr.dll", "filesys.exe", "nk.exe")}
    text_bases, mapped = [], {}
    for n, module in mods.items():
        if n == "nk.exe":  # Inspect only, never transfer to NK from a client stub.
            continue
        for start, data in module.sections:
            need(start not in mapped, "ROM module overlap")
            mapped[start] = data
        text_bases.append((module.start, module.start + len(module.text) - 8))
    for module, section, start, length, imprint in sym["registration"]["SECTIONS"]:
        if module != "NavigationRem.dll":
            continue
        p = restored / module / f"section_{section}.bin"
        pinned(p, imprint)
        b = p.read_bytes()
        need(length is not None and len(b) <= length and start not in mapped,
             "NavigationRem O32 virtual extent")
        mapped[start] = b.ljust(length, b"\0")
        if section == 0:
            text_bases.append((start, start + len(b) - 8))
    for l, r in zip(sorted(mapped), sorted(mapped)[1:]):
        need(l + len(mapped[l]) <= r, "overlapping pristine mappings")
    need(all(not a <= TID < a + len(b) for a,b in mapped.items()), "context supplied")
    return sym, mods, mapped, tuple(text_bases)


def inputs(repo, original_paths, isoscope):
    authors = repo / "research/omega-native-open-blocker-001/map_factory_002"
    mp = authors / "H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab"
    man = authors / "H26-MAP-FACTORY-002-MANIFEST.json"
    pinned(mp, MF2)
    pinned(man, MANIFEST)
    manifest = json.loads(man.read_text())
    need(manifest["native_accepted"] is False and manifest["installable"] is False
         and manifest["mp0_sha256"] == MF2 and Path(manifest["resources"]["MP0"]["file"]).name == mp.name
         and "ZONE.CFG" not in manifest["resources"] and "ABC" not in manifest["resources"],
         "not detached MF002 manifest")
    with mp.open("rb") as f:
        detached = {"name": mp.name, "sha256": MF2, "header94_sha256": dig(f.read(94)),
                    "manifest_sha256": MANIFEST, "iso_exists_or_mounted": False}
    original = {}
    for number, path in original_paths.items():
        want, leaf = ISOS[number]
        s = path.stat().st_size
        with path.open("rb") as f:
            need(file_digest(f, "sha256").hexdigest() == want, f"wrong original ISO {number}")
            at = isoscope["at"]
            b = at(f, 16 * 2048, 2048, s)
            need(b[:7] == b"\x01CD001\1", "original PVD marker")
            names, _, _ = isoscope["variant"](f, b, s, "ascii")
            ext = names[leaf][1]
            need(ext[2] is False and ext[0] % 2048 == 0 and ext[1] > 94, "MP0 extent")
            need("MISS.MP0" not in names and "GETVOLUMENAME.CMD" not in names and "ZONE.CFG" in names,
                 "negative path control unavailable")
            original[number] = {"name": leaf, "iso_sha256": want, "volume_label": b[40:72].decode("ascii").rstrip(),
                    "lba": ext[0] // 2048, "mp0_bytes": ext[1], "header94_sha256": dig(at(f, ext[0], 94, s)),
                    "zone_name_present": True, "volume_name_cmd_not_a_directory_entry": True}
    need(original["7184"]["lba"] == 68685 and original["7184"]["volume_label"] == "CD_7184",
         "BeNeLux original identity mismatch")
    return original, detached


def trace_cases(sym, mods, mapped, allowed, original, author):
    vm = sym["vm"]
    co, cd, fs, mg = (mods[i] for i in ("coredll.dll","cdfs.dll","filesys.exe","fsdmgr.dll"))
    se = co.exports()
    need(all(se[n][1] == a for n,a in DIGEST_PCS.items()) and se["fopen"][1] == FOPEN,
         "CRT/API export identities")
    ne = cd.exports()
    need(ne["FSD_CreateFileW"][1] == ne["cdfs_CreateFileW"][1] == CDFS and
         mg.exports()["FSDMGR_ReadDisk"][1] == PVD and fs.u(0x1101C+36) == FILESYS,
         "native CDFS dispatch or W32A Open entry")
    need(cd.import_at(0x876044, ("coredll.dll","wcscmp",se["wcscmp"]),DIGEST_PCS["wcscmp"]) ==
         DIGEST_PCS["wcscmp"] and cd.import_at(0x876068,
         ("fsdmgr.dll","FSDMGR_ReadDisk",mg.exports()["FSDMGR_ReadDisk"]),PVD) == PVD,
         "CDFS exact original import bindings")
    need(cd.u(READY) == 0 and cd.u(DRIVE) == 0, "not pristine CDFS O32 data")
    args = dict(create=0xFFFFD5EF, caller=0xFFFFFD79, debug=0xFFFFFDD3)
    need(co.u(CREATE+6,2) | 0xFFFF0000 == args["create"] and
         co.u(DIGEST_PCS["GetCallerProcess"]+6,2) | 0xFFFF0000 == args["caller"] and
         co.u(0x1FA8E22,2) | 0xFFFF0000 == args["debug"], "stock CE service selectors")
    # Establish the distinction from a physical file denial even with genuine
    # file names. Compare the CDFS diagnostic address by IAT and literal.
    fname_diag = cd.nul(cd.u(0x87422C), True)
    need("no iso9660 file system" in fname_diag and cd.u(cd.u(0x8749F4)) == DIGEST_PCS["NKDbgPrintfW"],
         "CDFS diagnostic strings/IAT changed")
    need(cd.nul(0x871AE4,True) == r"\GetVolumeName.cmd" and
         cd.nul(0x871B0C,True) == r"\getvolumename.cmd", "CDFS command literal drift")

    class TraceVM(vm["VM"]):
        def __init__(self):
            super().__init__(co.text)
            self.base = co.start
            self.trace = []
            self.focus = []
        def read(self, a, n):
            if a == self.pc and n == 2:
                self.trace.append((a,self.regs()))
            elif (PATH <= a < MODE + 12) or a in (TID,READY,DRIVE):
                self.focus.append((self.pc,a,n))
            for b,data in mapped.items():
                if b <= a <= b+len(data)-n:
                    return bytes(self.mem.get(a+i,x) for i,x in enumerate(data[a-b:a-b+n]))
            return super().read(a,n)

    def trial(entry, layer, path="", stop=None):
        v = TraceVM()
        raw = path.encode("ascii" if layer=="crt" else "utf-16le")
        need(len(raw)<480, "caller path buffer bound")
        def caller(v0):
            # strlen reads aligned words, so the initialized local argument is
            # padded beyond the NUL like measured caller storage. No OS bytes.
            v0.put(PATH,raw+bytes(16))
            v0.put(MODE,b"rb"+bytes(10))
            if layer in ("client","server","cdfs"):
                # Stock call arguments (OPEN_EXISTING and optional flags/template).
                v0.put(vm["STACK"]+0x10,pack("<3I",3,0,0))
        abi = {
            "crt": dict(r4=PATH,r5=MODE), "nav": dict(r4=0),
            "client": dict(r4=PATH,r5=0x80000000,r6=1,r7=0),
            "server": dict(r4=PATH,r5=0x80000000,r6=1,r7=0),
            "cdfs": dict(r4=0,r5=0,r6=PATH,r7=0x80000000),
        }[layer]
        kw = dict(entry=entry,allowed=allowed[0],allowed_extra=allowed[1:],setup=caller,
                  output_size=0,abi=abi,budget=800)
        if stop is not None:
            kw["stop_at"] = stop
        try:
            v.run(b"",**kw)
        except ValueError as e:
            err = str(e)
        else:
            need(stop is not None, "unexpected completed native path")
            err = None
        executed = [a for a,_ in v.trace]
        def reached(name):
            return DIGEST_PCS[name] in executed
        def reg(pc,field):
            return next(r[field] for p,r in v.trace if p==pc)
        f = dict(entry=hx(entry), observed_pc=hx(v.pc), vm_budget_units=v.steps,
                 executed_pcs_sha256=dig(b"".join(pack("<I",p) for p in executed)),
                 caller_path_abi_reads=sum(PATH<=a<MODE for _,a,_ in v.focus),
                 live_returned_handle=False, live_directory_lookup=False)
        if path:
            f["caller_path"] = path
        if layer == "nav":
            need(err == "unmapped operand 00005808/4 at 00ffc68a" and
                 (NAV_SYNC,TID,4) in v.focus and 0x101213C in executed and
                 0xFFB5C0 not in executed and int.from_bytes(v.read(REFS,4),"little")==1,
                 f"activation boundary drift: {err}")
            f.update(first_missing_read=hx(TID),reference_counter_incremented=True,
                     caller_index_scan_not_entered=0x1012094 not in executed,
                     legacy_dbfm_entry_executed=False, rm_media_call_executed=False)
        elif layer == "crt":
            expected = 2*(len(path)+1)
            need(err == "unmapped operand 00005808/4 at 01fa9a04" and
                 (CRT_SYNC,TID,4) in v.focus and reg(DIGEST_PCS["malloc"],"r4")==expected and
                 all(reached(n) for n in ("malloc","LocalAlloc","HeapAlloc","EnterCriticalSection")) and
                 not any(reached(n) for n in ("CreateFileW","MultiByteToWideChar")),
                 f"CRT allocation/TID boundary drift: {err}")
            f.update(first_missing_read=hx(TID),pathname_buffer_requested_bytes=expected,
                     last_live_pr=hx(v.regs()["PR"]), pathname_converted=False,
                     heap_lock_address=hx(reg(DIGEST_PCS["EnterCriticalSection"],"r4")),
                     w32a_requested=False)
        elif layer == "client":
            need(err == f"external control transfer {args['create']:08x}" and
                 not f["caller_path_abi_reads"] and not v.focus,
                 f"CreateFileW dispatch drift: {err}")
            f.update(requested_kernel_entry=hx(args["create"]), intended_apiset=20,
                     intended_method=9, registered_service_entered=False)
        elif layer == "server":
            need(err == f"external control transfer {args['caller']:08x}" and
                 reached("GetCallerProcess") and not f["caller_path_abi_reads"] and not v.focus,
                 f"direct FILESYS Open drift: {err}")
            f.update(requested_kernel_entry=hx(args["caller"]), caller_process_resolved=False,
                     client_dispatch_session=False)
        else:
            marks = [n for n,a in CDFS_BRANCHES.items() if a in executed]
            f.update(branches=marks,
                     iso9660_ready_word_read=any(a==READY for _,a,_ in v.focus),
                     read_sector_arguments_were_executed=False)
            if stop == PVD:
                want_regs = v.regs()
                need(err is None and marks == ["volume_name_command"] and
                     (0x873FE4,DRIVE,4) in v.focus and
                     (want_regs["r0"],want_regs["r4"],want_regs["r5"],want_regs["r6"]) == (PVD,0,16,1) and
                     PVD not in executed, f"PVD command route drift: {err}")
                f.update(first_unexecuted_target=hx(PVD), configured_disk_slot_value=want_regs["r4"],
                         read_sector_arguments_were_executed=True, requested_lba=16, requested_sectors=1,
                         sector_callback_executed=False)
            else:
                need(err == f"external control transfer {args['debug']:08x}" and
                     marks == ["ordinary_name","no_initialized_iso9660"] and
                     (0x874192,READY,4) in v.focus and
                     reached("NKDbgPrintfW") and not reached("SetLastError") and
                     v.read(READY,4)==bytes(4) and PVD not in executed,
                     f"unmounted CDFS gate drift: {err}")
                f.update(iso9660_ready_value=0, requested_debug_kernel_entry=hx(args["debug"]),
                         first_static_cleanup_unreached="SetLastError / INVALID_HANDLE_VALUE", 
                         diagnostic_means="no initialized ISO9660 filesystem", sector_callback_executed=False)
        if err is not None:
            f["boundary"]=err
        return f

    nav = trial(ACTIVATE,"nav")
    matrix = {}
    for tag,bare in (("BeNeLux_CD_7184",original["7184"]["name"]),
                     ("UK_CD_7188",original["7188"]["name"]),
                     ("absent_in_both_original_directories","MISS.MP0"),
                     ("frozen_author_basename_only_not_an_iso_member",author["name"]),
                     ("original_zone_path","ZONE.CFG")):
        relative = "\\DB\\"+bare
        absolute = "\\CDROM"+relative
        matrix[tag]=dict(crt_fopen=trial(FOPEN,"crt",absolute),
                         direct_win32_export=trial(CREATE,"client",absolute),
                         isolated_filesys_w32a_open=trial(FILESYS,"server",absolute),
                         isolated_cdfs_cold_open=trial(CDFS,"cdfs",relative))
    # Same-length original and negative control must have exact same retired PCs.
    be,missing = matrix["BeNeLux_CD_7184"],matrix["absent_in_both_original_directories"]
    need(all(be[key]["executed_pcs_sha256"] == missing[key]["executed_pcs_sha256"] for key in be),
         "destination-name independent cold trace controls diverged")
    for key in ("direct_win32_export","isolated_filesys_w32a_open","isolated_cdfs_cold_open"):
        need(len({r[key]["executed_pcs_sha256"] for r in matrix.values()})==1,
             "cold stages unexpectedly discriminated ordinary names")
    commands = {n:trial(CDFS,"cdfs",n,stop)
                for n,stop in ((r"\GetVolumeName.cmd",PVD),(r"\getvolumename.cmd",PVD),
                               (r"\Getvolumename.cmd",None))}
    return dict(nav_initial_activation=nav, ordinary_names=matrix,
                separate_cdfs_name_dispatch_controls=commands,
                cdfs_volume_initialized=False,
                dynamic_system_thread_identity_producer_executed=False,
                original_vs_author_true_first_divergence=None)


def run(repo, decoded, restored, bnl, uk):
    sym, mods, mapped, allowed = rom_modules(repo,decoded,restored)
    original, author = inputs(repo,{"7184":bnl,"7188":uk},sym["iso"])
    result = trace_cases(sym,mods,mapped,allowed,original,author)
    return dict(schema="mf004-pre-file-open-stage-boundaries-v1", base_commit=BASE,
        release="NO_GO", isolated_unchanged_stock_abi=True, stock_rom_sha256=ROM,
        originals_host_identity_only=original, author_host_identity_only=author,
        live_ce_session=False, cdfs_mounted=False, live_rm_provider=False,
        source_substituted=False, system_response_injected=False, transplanted_runtime_state=False,
        stock_code_modified=False, install_iso_created=False, observations=result)


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for a in ("repo","decoded","restored","benelux_iso","uk_ireland_iso"):
        p.add_argument(a,type=Path)
    a=p.parse_args()
    result=run(a.repo,a.decoded,a.restored,a.benelux_iso,a.uk_ireland_iso)
    print(json.dumps(result,indent=2,sort_keys=True))
