"""Metadata-only preflight for this project's own future WinCE lab probe .EXE.

No loading, rewriting, binary production, authenticity, or permission check.
Requires a PE32 SH-4 CE GUI application and inventories declared imports. This
does not establish CE 2.12 loader/ABI support or say what a binary really does.
"""
from argparse import ArgumentParser
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from

LIMIT = 4 * 1024 * 1024
PINNED_EXPORT_RECEIPT_SHA256 = "65ccaf172562fc38b61019780b1033b8c152d15bd8af60724d08a1293870a8c3"
EXPECTED = frozenset(("GetFileAttributesW", "CreateFileW", "GetFileSize", "SetFilePointer",
                      "ReadFile", "CloseHandle", "GetLastError"))


def require(ok, why):
    if not ok:
        raise ValueError(why)


@dataclass(frozen=True)
class Section:
    va: int
    vsize: int
    raw: int
    rsize: int
    flags: int


def not_overlapping(pairs):
    pairs = sorted((a, b) for a, b in pairs if a != b)
    return all(aend <= bstart for (_, aend), (bstart, _) in zip(pairs, pairs[1:]))


def pinned_ordinals(receipt):
    require(sha256(receipt).hexdigest() == PINNED_EXPORT_RECEIPT_SHA256,
            "unmatched pinned COREDLL public export receipt")
    obj = json.loads(receipt)
    require(obj["library"] == "coredll.dll" and obj["accepted_gate_01"] is False,
            "invalid pinned export receipt scope")
    rows = {f"#{v['ordinal']}": name for name,v in obj["exports"].items()
            if v["in_probe_source"] is True and v["executable_section"] is True}
    require(set(rows.values()) == EXPECTED and len(rows) == len(EXPECTED),
            "missing pinned public imports")
    return rows


def metadata(data, export_receipt=None):
    require(64 <= len(data) <= LIMIT and data[:2] == b"MZ", "not a bounded PE file")
    pe = unpack_from("<I", data, 0x3c)[0]
    require(64 <= pe <= len(data)-24 and data[pe:pe+4] == b"PE\0\0", "bad PE header")
    machine, nsecs, _, _, _, opt_len, flags = unpack_from("<HHIIIHH", data, pe+4)
    opt = pe+24
    require(machine == 0x1a6 and 1 <= nsecs <= 32 and flags & 2 and not flags & 0x2000,
            "not an SH-4 executable application")
    require(opt_len >= 112 and opt+opt_len+40*nsecs <= len(data), "short optional header or sections")
    magic = unpack_from("<H", data, opt)[0]
    subsystem = unpack_from("<H", data, opt+68)[0]
    require((magic, subsystem) == (0x10b, 9), "not PE32 with the Windows CE GUI subsystem")
    entry = unpack_from("<I", data, opt+16)[0]
    size_image, size_headers = unpack_from("<II", data, opt+56)
    require(0 < size_image < (1 << 31) and opt+opt_len+40*nsecs <= size_headers <= len(data),
            "bad image/header extent")
    dirs = unpack_from("<I", data, opt+92)[0]
    require(2 <= dirs <= (opt_len-96)//8, "inconsistent PE data directories")
    imp_va, imp_size = unpack_from("<II", data, opt+104)
    require(40 <= imp_size <= 1 << 16, "import directory is absent or outside review bounds")
    secs = []
    for i in range(nsecs):
        a = opt+opt_len+40*i
        vsize, va, rsize, raw = unpack_from("<4I", data, a+8)
        sec = Section(va,vsize,raw,rsize,unpack_from("<I", data, a+36)[0])
        require(size_headers <= va <= size_image-max(vsize,rsize), "invalid virtual section extent")
        require(not rsize or size_headers <= raw <= len(data)-rsize, "invalid physical section extent")
        secs.append(sec)
    require(not_overlapping((s.va, s.va+max(s.vsize,s.rsize)) for s in secs)
            and not_overlapping((s.raw, s.raw+s.rsize) for s in secs), "aliased sections")

    def locate(a, n):
        matches = [s for s in secs if s.va <= a and a+n <= s.va+s.rsize]
        require(len(matches) == 1, "directory RVA is not backed by one physical section")
        s = matches[0]
        return s, s.raw+a-s.va

    def at(a, n):
        _, off = locate(a,n)
        return data[off:off+n]

    def string(a):
        s, p = locate(a,1)
        end = data.find(b"\0", p, min(p+256,s.raw+s.rsize))
        require(end > p and all(32 <= c <= 126 for c in data[p:end]),
                "unterminated or non-ASCII import string")
        return data[p:end].decode("ascii")

    ex, _ = locate(entry, 1)
    require(entry < ex.va+ex.vsize and bool(ex.flags&0x20000000), "entry is not in executable code")
    names = {}
    at(imp_va, imp_size)
    for x in range(0, imp_size-19, 20):
        lookup, stamp, links, name, iat = unpack_from("<5I", at(imp_va+x,20))
        if not any((lookup,stamp,links,name,iat)):
            break
        require(name and iat, "incomplete import descriptor")
        library = string(name).casefold()
        require(library not in names, "duplicate imported DLL descriptor")
        funcs = set()
        start = lookup or iat
        for n in range(512):
            word = unpack_from("<I", at(start+4*n,4))[0]
            at(iat+4*n,4)  # require corresponding physical thunk slot
            if not word:
                require(bool(funcs), "empty import table")
                break
            if word & 0x80000000:
                require(not word & 0x7fff0000 and word & 0xffff, "invalid import ordinal field")
                label = "#" + str(word & 0xffff)
            else:
                at(word, 2)  # hint precedes the name
                label = string(word + 2)
            require(label not in funcs, "duplicate import")
            funcs.add(label)
        else:
            raise ValueError("unterminated bounded thunk table")
        names[library] = sorted(funcs)
    else:
        raise ValueError("unterminated bounded import directory")
    co = set(names.get("coredll.dll", ()))
    extra_names = sorted(n for n in co-EXPECTED if not n.startswith("#"))
    absent = sorted(EXPECTED-co)
    ordinals = sorted(n for n in co if n.startswith("#"))
    staged = not extra_names and not absent and not ordinals and set(names) == {"coredll.dll"}
    known = {} if export_receipt is None else pinned_ordinals(export_receipt)
    mapped = {ordinal: known[ordinal] for ordinal in ordinals if ordinal in known}
    after = (co - set(mapped.keys())) | set(mapped.values())
    return {
        "schema": "omega-007-own-probe-pe-preflight-v1",
        "scope": "metadata_only", "sha256": sha256(data).hexdigest(),
        "byte_count": len(data), "machine": "SH-4 (0x01a6)", "format": "PE32",
        "windows_ce_gui_subsystem": subsystem,
        "subsystem_version_declared": list(unpack_from("<HH", data, opt+48)),
        "libraries_and_declared_imports": names,
        "ordinary_probe_names_absent_or_ordinal_only": absent,
        "unresolved_coredll_ordinals": [n for n in ordinals if n not in mapped],
        "other_named_coredll_imports_for_review": extra_names,
        "named_probe_profile_matches": staged,
        "coredll_pinned_public_ordinal_matches": mapped,
        "profile_matches_with_pinned_ordinal_map": (
            export_receipt is not None and after == EXPECTED and set(names) == {"coredll.dll"}
            and len(co) == len(EXPECTED)),
        "coredll_export_receipt_sha256": PINNED_EXPORT_RECEIPT_SHA256 if export_receipt is not None else None,
        "requires_target_sdk_and_abi_review": True,
        "executable_loaded_or_run": False, "accepted_gate_01": False, "release": "NO_GO",
    }


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("own_probe", type=Path)
    p.add_argument("--coredll-export-receipt", type=Path)
    a = p.parse_args()
    try:
        receipt = None
        if a.coredll_export_receipt is not None:
            with a.coredll_export_receipt.open("rb") as ref:
                receipt = ref.read(65537)
            require(len(receipt) <= 65536, "oversized export receipt")
        with a.own_probe.open("rb") as source:
            candidate = source.read(LIMIT+1)
        print(json.dumps(metadata(candidate, receipt), sort_keys=True, indent=2))
    except (ValueError, OSError) as exc:
        p.exit(2, f"preflight rejected: {exc}\n")
