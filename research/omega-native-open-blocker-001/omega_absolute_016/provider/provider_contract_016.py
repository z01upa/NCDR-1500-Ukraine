#!/usr/bin/env python3
"""Run an independent, OS-backed read-only file contract, never grant OEM credit."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
PREFIX, FULL, TAIL = 64, 6663, 11
FLIP = 4097
FIXTURE = "fixture-Ї-Ω.bin"
NEW_FILE = "new-Ї-Ω.bin"
MISSING = "absent-Ї-Ω.bin"
SCOPE = "linux_posix_control_only"


class EvidenceError(ValueError):
    """A captured trace or requested evidence binding did not match."""


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fixture() -> bytes:
    return bytes(((i * 73) ^ (i >> 3) ^ (i >> 8) ^ 0xBD) & 255 for i in range(FULL))


@dataclass(frozen=True)
class Row:
    seq: int
    session: str
    pid: int
    tid: int
    name: str
    generation: int
    fd: int
    dev: int
    inode: int
    request: int
    ok: int
    error: int
    before: int
    after: int
    count: int
    raw: bytes

    @property
    def storage_key(self) -> tuple[int, int]:
        return self.dev, self.inode

    @property
    def file_key(self) -> tuple[int, int, int]:
        return self.fd, self.dev, self.inode

    def public(self) -> dict[str, object]:
        out = {
            "step": self.name,
            "generation": self.generation,
            "request": self.request,
            "ok": bool(self.ok),
            "errno": self.error,
            "offset_before": self.before if self.before >= 0 else None,
            "offset_after": self.after if self.after >= 0 else None,
            "bytes": self.count,
        }
        if self.raw:
            out["payload_sha256"] = sha(self.raw)
        return out


def parse(raw: bytes) -> tuple[Row, ...]:
    if not 0 < len(raw) < 65536:
        raise EvidenceError("trace-size")
    rows = []
    try:
        for s in raw.decode("ascii").splitlines():
            fields = s.split(" ")
            if len(fields) != 16:
                raise EvidenceError("trace-columns")
            if not (re.fullmatch(r"[0-9a-f]{32}", fields[1]) and
                    re.fullmatch(r"[a-z-]+", fields[4]) and
                    (fields[15] == "-" or
                     re.fullmatch(r"(?:[0-9a-f]{2})+", fields[15]))):
                raise EvidenceError("trace-fields")
            numeric = fields[0:1] + fields[2:4] + fields[5:15]
            if any(not re.fullmatch(r"-?(?:[1-9][0-9]{0,19}|0)", x)
                   for x in numeric):
                raise EvidenceError("trace-number")
            payload = b"" if fields[15] == "-" else bytes.fromhex(fields[15])
            row = Row(int(fields[0]), fields[1], int(fields[2]), int(fields[3]),
                      fields[4], *map(int, fields[5:15]), payload)
            if row.count != len(payload) or row.count > FULL:
                raise EvidenceError("trace-count")
            rows.append(row)
    except UnicodeDecodeError as e:
        raise EvidenceError("trace-not-ascii") from e
    return tuple(rows)


@dataclass(frozen=True)
class Context:
    scope: str
    session: str
    pid: int
    tid: int
    source_sha256: str
    generation: int
    file_key: tuple[int, int, int]


@dataclass(frozen=True)
class Snapshot:
    context: Context
    data: bytes

    def read_bound(self, requirement: Context, offset: int, size: int) -> bytes:
        """Give traced bytes only to the exact local capture, never to OEM."""
        if self.context.scope != SCOPE or requirement != self.context:
            raise EvidenceError("consumer-context-mismatch")
        if sha(self.data) != self.context.source_sha256:
            raise EvidenceError("consumer-content-mismatch")
        if (type(offset) is not int or type(size) is not int or offset < 0 or
                size < 1 or offset + size > len(self.data)):
            raise EvidenceError("consumer-window-out-of-bounds")
        return self.data[offset:offset + size]


def verify(rows: tuple[Row, ...], *, session: str, source: bytes,
           current_at_reopen: bytes, replaced: bool) -> tuple[Snapshot, Snapshot]:
    """Check actual same-process ordered observations against independent bytes."""
    if not rows or not re.fullmatch(r"[0-9a-f]{32}", session):
        raise EvidenceError("trace-session")
    if any(r.session != session or (r.pid, r.tid) != (rows[0].pid, rows[0].tid)
           or r.pid <= 0 or r.tid <= 0 for r in rows):
        raise EvidenceError("trace-session")
    s, t = len(source), len(current_at_reopen)
    if not TAIL <= s <= FULL or not TAIL <= t <= FULL:
        raise EvidenceError("fixture-size")
    missing = (0, -1, 0, 0)
    # Named calls model the POSIX plan, not OEM policy or Windows error codes.
    # Each tuple: event, generation, operation argument, success, errno,
    # pointer before and after, and independently predicted captured bytes.
    flags = fcntl.LOCK_NB
    model = [
        ("open-primary", 1, 0, 1, 0, -1, 0, b""),
        ("flock-primary", 1, fcntl.LOCK_SH | flags, 1, 0, 0, 0, b""),
        ("read-prefix", 1, PREFIX, 1, 0, 0, min(s, PREFIX), source[:PREFIX]),
        ("open-contender", 2, 0, 1, 0, -1, 0, b""),
        ("flock-exclusive", 2, fcntl.LOCK_EX | flags, 0, errno.EWOULDBLOCK, 0, 0, b""),
        ("close-contender", 2, 0, 1, 0, 0, -1, b""),
        ("open-peer", 3, 0, 1, 0, -1, 0, b""),
        ("flock-peer", 3, fcntl.LOCK_SH | flags, 1, 0, 0, 0, b""),
        ("read-peer", 3, TAIL, 1, 0, 0, TAIL, source[:TAIL]),
        ("close-peer", 3, 0, 1, 0, TAIL, -1, b""),
    ]
    if replaced:
        model.append(("replace-path", 0, 0, 1, 0, -1, -1, b""))
    p = min(s, PREFIX)
    model.extend((
        ("read-rest", 1, FULL - PREFIX, 1, 0, p, s, source[p:]),
        ("read-eof", 1, 1, 1, 0, s, s, b""),
        ("seek-tail", 1, -TAIL, 1, 0, s, s - TAIL, b""),
        ("read-tail", 1, TAIL + 8, 1, 0, s - TAIL, s, source[-TAIL:]),
        ("read-tail-eof", 1, 1, 1, 0, s, s, b""),
        ("seek-before-start", 1, -1, 0, errno.EINVAL, s, s, b""),
        ("close-primary", 1, 0, 1, 0, s, -1, b""),
        ("read-closed", 1, 1, 0, errno.EBADF, -1, -1, b""),
        ("open-missing", 0, 0, 0, errno.ENOENT, -1, -1, b""),
        ("reopen", 4, 0, 1, 0, -1, 0, b""),
        ("read-reopen", 4, FULL, 1, 0, 0, t, current_at_reopen),
        ("close-reopen", 4, 0, 1, 0, t, -1, b""),
    ))
    if len(rows) != len(model):
        raise EvidenceError("trace-length")
    handles: dict[int, Row] = {}
    by_name: dict[str, Row] = {}
    for i, (r, m) in enumerate(zip(rows, model, strict=True), 1):
        name, gen, request, ok, err, before, after, data = m
        if (i, name, gen, request, ok, err) != (
            r.seq, r.name, r.generation, r.request, r.ok, r.error
        ):
            raise EvidenceError(f"trace-step:{name}")
        if r.count != len(data):
            raise EvidenceError(f"byte-count:{name}")
        if (before, after) != (r.before, r.after):
            raise EvidenceError(f"offset:{name}")
        if data != r.raw:
            mismatch = next(j for j, pair in enumerate(zip(data, r.raw, strict=True))
                            if pair[0] != pair[1])
            raise EvidenceError(f"content:{name}:{r.before + mismatch}")
        if (r.generation, *r.file_key) == missing and gen == 0:
            pass
        elif gen == 0 or r.fd < 0 or r.dev < 0 or r.inode <= 0:
            raise EvidenceError(f"unexpected-file-object:{name}")
        elif name in ("open-primary", "open-contender", "open-peer", "reopen"):
            handles[gen] = r
        elif gen not in handles or r.file_key != handles[gen].file_key:
            raise EvidenceError(f"handle-lineage:{name}")
        by_name[name] = r
    primary, reopened = handles[1], handles[4]
    if any(handles[g].fd == primary.fd or handles[g].storage_key != primary.storage_key
           for g in (2, 3)):
        raise EvidenceError("simultaneous-descriptor-lineage")
    if replaced == (primary.storage_key == reopened.storage_key):
        raise EvidenceError("open-path-object-rebind")
    retained = by_name["read-prefix"].raw + by_name["read-rest"].raw
    fresh = by_name["read-reopen"].raw
    return (
        Snapshot(Context(SCOPE, session, primary.pid, primary.tid,
                         sha(retained), 1, primary.file_key), retained),
        Snapshot(Context(SCOPE, session, reopened.pid, reopened.tid,
                         sha(fresh), 4, reopened.file_key), fresh),
    )


def run_checked(args: list[str], *, cwd: Path, env: dict[str, str] | None = None,
                timeout: int = 40) -> bytes:
    proc = subprocess.run(args, cwd=cwd, env=env, capture_output=True,
                          check=False, timeout=timeout)
    if proc.returncode != 0:
        details = proc.stderr.decode("utf-8", errors="replace").strip()[-700:]
        raise EvidenceError(f"{Path(args[0]).name} returned {proc.returncode}: {details}")
    if proc.stderr:
        raise EvidenceError(f"unexpected stderr from {Path(args[0]).name}")
    return proc.stdout


def binary_path(name: str) -> str:
    return os.path.abspath(name) if "/" in name else name


def run_fixture(exe: Path, directory: Path, source: bytes,
                replacement: bytes | None = None) -> tuple[str, tuple[Row, ...]]:
    directory.mkdir()
    (directory / FIXTURE).write_bytes(source)
    if replacement is not None:
        (directory / NEW_FILE).write_bytes(replacement)
    session = secrets.token_hex(16)
    out = run_checked([str(exe), session, "hold" if replacement is None else "replace"],
                      cwd=directory)
    if ((directory / FIXTURE).read_bytes() !=
            (source if replacement is None else replacement) or
            (directory / MISSING).exists() or (directory / NEW_FILE).exists()):
        raise EvidenceError("unexpected-file-system-side-effect")
    return session, parse(out)


def rejected(call, expect: str) -> str:
    try:
        call()
    except EvidenceError as e:
        if str(e) == expect:
            return str(e)
        raise
    raise EvidenceError(f"unexpected acceptance of {expect}")


def case_artifact(rows: tuple[Row, ...], primary: Snapshot,
                  reopened: Snapshot) -> dict[str, object]:
    return {
        "event_count": len(rows),
        "same_process_and_thread": True,
        "primary_sha256": primary.context.source_sha256,
        "reopen_sha256": reopened.context.source_sha256,
        "same_file_identity": primary.context.file_key[1:] == reopened.context.file_key[1:],
        "observed": [r.public() for r in rows],
    }


def run(cc: str, scratch: Path | None) -> dict[str, object]:
    if scratch is not None:
        scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="o16-provider-", dir=scratch) as tmp:
        work = Path(tmp).resolve()
        exe = work / "fileprobe"
        c = ROOT / "fileprobe_posix_016.c"
        cc = binary_path(cc)
        run_checked([cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                     str(c), "-o", str(exe)], cwd=work)
        original = fixture()
        altered = bytearray(original)
        altered[FLIP] ^= 1
        altered = bytes(altered)
        truncated = original[:-1]

        a, rows_a = run_fixture(exe, work / "same", original)
        old, fresh = verify(rows_a, session=a, source=original,
                            current_at_reopen=original, replaced=False)
        b, rows_b = run_fixture(exe, work / "swapped", original, altered)
        still_old, after_replace = verify(rows_b, session=b, source=original,
                                          current_at_reopen=altered, replaced=True)
        c_id, rows_c = run_fixture(exe, work / "short", truncated)
        short_open, short_reopen = verify(rows_c, session=c_id, source=truncated,
                                           current_at_reopen=truncated, replaced=False)
        if len({a, b, c_id}) != 3:
            raise EvidenceError("trace-session-collision")

        # Feed actually captured bytes to a scoped consumer, and exercise causal
        # substitutions on separately captured real ordinary file streams.
        start, width = FLIP - 4, 16
        old_slice = still_old.read_bound(still_old.context, start, width)
        new_slice = after_replace.read_bound(after_replace.context, start, width)
        if (old_slice == new_slice or
                [j for j, ns in enumerate(zip(old_slice, new_slice, strict=True))
                 if ns[0] != ns[1]] != [4]):
            raise EvidenceError("path-replacement-differential")
        bad = {
            "spliced_session": rejected(
                lambda: verify((*rows_a[:-3], *rows_b[-3:]), session=a, source=original,
                               current_at_reopen=original, replaced=False), "trace-session"),
            "wrong_data_same_path_length_and_prefix": rejected(
                lambda: verify(rows_b, session=b, source=original,
                               current_at_reopen=original, replaced=True),
                f"content:read-reopen:{FLIP}"),
            "short_file_despite_matching_prefix": rejected(
                lambda: verify(rows_c, session=c_id, source=original,
                               current_at_reopen=original, replaced=False),
                "byte-count:read-rest"),
            "reopen_same_bytes_different_open_generation": rejected(
                lambda: fresh.read_bound(old.context, 0, PREFIX), "consumer-context-mismatch"),
            "reopen_same_path_different_source": rejected(
                lambda: after_replace.read_bound(still_old.context, start, width),
                "consumer-context-mismatch"),
            "same_bytes_other_capture": rejected(
                lambda: still_old.read_bound(old.context, 0, PREFIX), "consumer-context-mismatch"),
            "eof_must_not_fabricate_payload": rejected(
                lambda: old.read_bound(old.context, FULL - 1, 2),
                "consumer-window-out-of-bounds"),
        }
        return {
            "schema": "OMEGA016.provider-file-contract.v1",
            "scope": SCOPE,
            "disposition": "NON_DRIVABLE",
            "acceptance": {"status": "BLOCKER 001 / NO_GO", "native_credit": False,
                           "oem_filesys": False, "w32a": False, "cdfs": False,
                           "data_manager": False, "wine_runtime": False},
            "inputs": {"synthetic_fixture_bytes": FULL, "fixture_sha256": sha(original),
                       "fixture_prefix_sha256": sha(original[:PREFIX]),
                       "posix_probe_source_sha256": sha((ROOT / "fileprobe_posix_016.c").read_bytes()),
                       "windows_probe_source_sha256": sha((ROOT / "fileprobe_016.c").read_bytes())},
            "observations": {
                "baseline": case_artifact(rows_a, old, fresh),
                "path_replacement": case_artifact(rows_b, still_old, after_replace),
                "truncated_control": case_artifact(rows_c, short_open, short_reopen),
                "changed_offset": FLIP,
                "identical_prefix_after_replacement": still_old.data[:PREFIX] == after_replace.data[:PREFIX],
                "primary_read_bytes": len(old.data),
                "primary_prefix_bytes": PREFIX,
                "total_actual_events": len(rows_a) + len(rows_b) + len(rows_c),
            },
            "negative": bad,
            "handoff": {
                "scope_limited_to": SCOPE,
                "local_windows": [{"offset": start, "length": width, "before_sha256": sha(old_slice),
                                   "after_sha256": sha(new_slice)}],
                "route": {"live_provider_admitted": False,
                          "requires": ["verified OEM session and current thread",
                                       "original volume and real live provider context",
                                       "registered exact region and physical graph revision"]},
                "atlas": {"live_provider_admitted": False,
                          "requires": ["verified OEM session and live Data Manager registration",
                                       "exact FEA/MP0 pair", "live graphics and surface owner"]},
                "binding_fields": ["scope", "session", "pid", "tid", "source_sha256",
                                   "generation", "file_key"],
            },
        }


def build_win64(cc: str, output: Path, objdump: str) -> dict[str, object]:
    exe = output.resolve()
    if not exe.parent.is_dir() or exe.exists() or exe.is_symlink():
        raise EvidenceError("Win64 output must be new in an existing directory")
    cc, objdump = binary_path(cc), binary_path(objdump)
    env = dict(os.environ)
    env["PATH"] = str(Path(cc).parent) + os.pathsep + env.get("PATH", "")
    with tempfile.TemporaryDirectory(prefix="o16-win64-", dir=exe.parent) as tmp:
        target = Path(tmp) / "probe.exe"
        c = ROOT / "fileprobe_016.c"
        run_checked([cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                     "-D__USE_MINGW_ANSI_STDIO=1", "-static", "-s",
                     "-Wl,--no-insert-timestamp", str(c), "-o", str(target)], cwd=ROOT,
                    env=env)
        listing = run_checked([objdump, "-p", str(target)], cwd=ROOT, env=env).decode("ascii")
        calls = ["CreateFileW", "SetFilePointer", "ReadFile", "CloseHandle"]
        if ("file format pei-x86-64" not in listing or "Magic" not in listing or
                not all(re.search(rf"\b{api}\b", listing) for api in calls)):
            raise EvidenceError("wrong Windows PE import contract")
        payload = target.read_bytes()
        # Exclusive create so a prior binary can never be overwritten.
        with exe.open("xb") as handle:
            handle.write(payload)
        return {"schema": "OMEGA016.win64-compile-only.v1",
                "pe": "PE32+ / x86-64 desktop", "imports": calls, "source_sha256": sha(c.read_bytes()),
                "pe_sha256": sha(payload), "runtime_verified": False, "oem_credit": False}


def cli() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="action", required=True)
    cmd = sub.add_parser("run", help="exercise ordinary Linux file objects")
    cmd.add_argument("--cc", default="cc")
    cmd.add_argument("--scratch", type=Path)
    win = sub.add_parser("build-win64", help="compile desktop Win64 probe; no CE support claimed")
    win.add_argument("--cc", required=True)
    win.add_argument("--objdump", required=True)
    win.add_argument("--output", required=True, type=Path)
    args = p.parse_args()
    try:
        result = (run(args.cc, args.scratch) if args.action == "run" else
                  build_win64(args.cc, args.output, args.objdump))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"provider contract: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(cli())
