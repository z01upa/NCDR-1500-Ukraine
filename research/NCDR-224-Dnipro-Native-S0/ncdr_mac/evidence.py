"""Local append-only evidence records and read-only external research planning.
No archive extraction or execution of imported modules. Python 3.9+.
"""
import ast
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shlex
import stat
import sys
import tempfile
import unicodedata
import uuid
import zipfile
import zlib

MAX_FILES = 20000
MAX_BYTES = 2 * 1024**3
MAX_CODE = 256 * 1024
MAX_DIRECTORY = 16 * 1024**2


def _digest(file, size, collect=False):
    h = hashlib.sha256()
    code = bytearray()
    remaining = size
    while remaining:
        part = file.read(min(remaining, 1024**2))
        if not part:
            raise ValueError("Truncated input")
        remaining -= len(part)
        h.update(part)
        if collect:
            code.extend(part)
    if file.read(1):
        raise ValueError("Input grew during inspection")
    return h.hexdigest(), bytes(code)


def _id(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _file(path, collect=False):
    path = Path(path)
    initial = path.lstat()
    if not stat.S_ISREG(initial.st_mode):
        raise ValueError("Only ordinary files allowed: " + str(path))
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        if _id(os.fstat(f.fileno())) != _id(initial):
            raise ValueError("Input changed before inspection")
        digest, data = _digest(f, initial.st_size, collect and initial.st_size <= MAX_CODE)
        if _id(initial) != _id(os.fstat(f.fileno())) or _id(initial) != _id(path.lstat()):
            raise ValueError("Input changed during inspection")
    return digest, initial.st_size, data


def record(directory, operation, input_path=None, output_path=None, *, parameters=None,
           result="UNVERIFIED", evidence_level="NEW_MAC_TEST_VERIFIED", limitations=None,
           command=None, version="1.0-mac"):
    """Create exactly one immutable-by-convention JSON file; never replace a record."""
    directory = Path(directory).expanduser().absolute()
    if directory.is_symlink():
        raise ValueError("Evidence directory cannot be a symbolic link")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    rid = uuid.uuid4().hex
    dest = directory / (rid + ".json")
    if command is None:
        command = sys.argv
    if not isinstance(command, str):
        command = shlex.join([str(x) for x in command])
    row = dict(EXPERIMENT_ID=rid, DATE=dt.datetime.now(dt.timezone.utc).isoformat(),
               TOOL_VERSION=version, OPERATION=operation, PARAMETERS=parameters or {},
               VERIFICATION_RESULT=result, EVIDENCE_LEVEL=evidence_level,
               LIMITATIONS=limitations or [], REPRODUCTION_COMMAND=command,
               RECORD_PATH=str(dest))
    for role, path in (("INPUT", input_path), ("OUTPUT", output_path)):
        if path is not None:
            path = Path(path).expanduser().absolute()
            digest, size, _ = _file(path)
        else:
            digest = size = None
        row[role + "_PATH"] = str(path) if path is not None else None
        row[role + "_SIZE"] = size
        row[role + "_SHA256"] = digest
    payload = json.dumps(row, ensure_ascii=False, sort_keys=True,
                         allow_nan=False, indent=2, default=str).encode("utf-8") + b"\n"
    fd, temp = tempfile.mkstemp(dir=directory, prefix=".pending-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        # Atomic no-replace publication of NEW metadata, never of original data.
        os.link(temp, dest)
    finally:
        os.unlink(temp)
    return json.loads(payload)


def _key(name):
    if (not name or len(name) > 1024 or "\\" in name or ":" in name
            or any(ord(c) < 32 for c in name)
            or any(p in ("", ".", "..") or p.endswith((" ", ".")) for p in name.split("/"))):
        raise ValueError("Unsafe relative path")
    return unicodedata.normalize("NFC", name).casefold()


def _metadata(name, size, digest, code):
    ext = Path(name).suffix.lower()
    oem = ext in (".mp0", ".rt", ".rl", ".dll", ".exe", ".bin", ".iso")
    info = dict(path=name, size=size, sha256=digest, type=ext.lstrip(".") or "unknown",
                provenance="OEM_CANDIDATE_UNVERIFIED" if oem else "UNCLASSIFIED",
                available=True, readable=True)
    if ext == ".py":
        if size > MAX_CODE:
            info["analysis"] = "SIZE_LIMIT"
            return info
        try:
            tree = ast.parse(code)
            info["api"] = sorted(set(n.name + "(" + ast.unparse(n.args) + ")" if hasattr(n, "args") else n.name
                                     for n in tree.body if isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                                     and not n.name.startswith("_")))
            imports = set()
            for n in ast.walk(tree):
                if isinstance(n, ast.Import):
                    imports.update(a.name.split(".")[0] for a in n.names)
                elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
                    imports.add(n.module.split(".")[0])
            info["imports"] = sorted(imports)
            info["analysis"] = "STATIC_SIGNATURES_ONLY"
        except (SyntaxError, RecursionError, ValueError, UnicodeError, LookupError):
            info["analysis"] = "UNSUPPORTED_PYTHON_SYNTAX"
    return info


def inventory(path):
    """Inventory a local research directory, regular file or ordinary ZIP, without extraction."""
    root = Path(path).expanduser().absolute()
    rows, seen = [], set()
    total = 0

    def check(name, size):
        nonlocal total
        key = _key(name)
        if key in seen:
            raise ValueError("Case or Unicode path collision: " + name)
        seen.add(key)
        total += size
        if size < 0 or total > MAX_BYTES or len(seen) > MAX_FILES:
            raise ValueError("Inventory budget exceeded")

    if root.is_symlink():
        raise ValueError("No symbolic links")
    if root.is_dir():
        def fail(err):
            raise err
        for base, dirs, names in os.walk(root, followlinks=False, onerror=fail):
            dirs[:] = sorted(d for d in dirs if d not in (".git", "__pycache__", ".venv"))
            for d in dirs:
                c = Path(base) / d
                if c.is_symlink():
                    raise ValueError("Directory link not allowed")
                check(c.relative_to(root).as_posix(), 0)
            for name in sorted(names):
                p = Path(base) / name
                rel = p.relative_to(root).as_posix()
                check(rel, p.lstat().st_size)
                sha, size, code = _file(p, name.lower().endswith(".py"))
                rows.append(_metadata(rel, size, sha, code))
    elif root.suffix.lower() == ".zip":
        if not root.is_file() or root.stat().st_size > MAX_BYTES:
            raise ValueError("Invalid or oversized archive")
        try:
            with root.open("rb") as source:
                # Limit metadata before constructing ZipFile (which eagerly allocates it).
                header = zipfile._EndRecData(source)
                if (not header or header[zipfile._ECD_ENTRIES_TOTAL] > MAX_FILES
                        or header[zipfile._ECD_SIZE] > MAX_DIRECTORY):
                    raise ValueError("ZIP metadata budget exceeded or invalid archive")
                source.seek(0)
                with zipfile.ZipFile(source) as z:
                    entries = z.infolist()
                    for e in entries:
                        if e.orig_filename != e.filename or e.flag_bits & 1:
                            raise ValueError("Ambiguous or encrypted ZIP member")
                        kind = stat.S_IFMT(e.external_attr >> 16)
                        if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
                            raise ValueError("Links and special files are unsupported")
                        check(e.filename[:-1] if e.is_dir() else e.filename, e.file_size)
                        if e.compress_type not in (0, zipfile.ZIP_DEFLATED) or e.file_size > 500 * max(1, e.compress_size):
                            raise ValueError("ZIP compression not supported or excessive")
                    for e in entries:
                        if not e.is_dir():
                            with z.open(e) as f:
                                sha, code = _digest(f, e.file_size, e.filename.lower().endswith(".py")
                                                    and e.file_size <= MAX_CODE)
                            rows.append(_metadata(e.filename, e.file_size, sha, code))
        except (zipfile.BadZipFile, zlib.error, RuntimeError, EOFError) as err:
            raise ValueError("Unreadable ZIP archive: " + str(err)) from err
    else:
        check(root.name, root.lstat().st_size)
        sha, size, code = _file(root, root.suffix.lower() == ".py")
        rows.append(_metadata(root.name, size, sha, code))
    rows.sort(key=lambda r: _key(r["path"]))
    return dict(source=str(root), count=len(rows), total_bytes=total, files=rows,
                exclusions=[".git", "__pycache__", ".venv"] if root.is_dir() else [])


def import_plan(source, baseline):
    """Read-only proposal. Never extract, merge, run or rewrite a source file."""
    new, old = inventory(source), inventory(baseline)
    by_path = {_key(x["path"]): x for x in old["files"]}
    hashes = {}
    for x in old["files"]:
        hashes.setdefault(x["sha256"], x["path"])
    modules = {Path(x["path"]).stem for x in new["files"] + old["files"]}
    modules.update(Path(x["path"]).parent.name for x in new["files"] + old["files"]
                   if Path(x["path"]).name == "__init__.py")
    actions = []
    for x in new["files"]:
        key = _key(x["path"])
        other = by_path.get(key)
        duplicate = hashes.get(x["sha256"])
        if other and other["sha256"] != x["sha256"]:
            action = "CONFLICT_KEEP_BOTH"
        elif duplicate is not None:
            action = "DUPLICATE"
        else:
            action = "REVIEW_ONLY"
        row = dict(path=x["path"], sha256=x["sha256"], action=action,
                   existing_sha256=other["sha256"] if other else None, duplicate_of=duplicate)
        if "api" in x and other and "api" in other:
            row["api_added"] = sorted(set(x["api"]) - set(other["api"]))
            row["api_removed"] = sorted(set(other["api"]) - set(x["api"]))
        if "imports" in x:
            # Do not call find_spec() on external trees; imports can execute code.
            row["dependencies_to_check"] = sorted(set(x["imports"]) - modules - set(sys.builtin_module_names)
                                                    - set(getattr(sys, "stdlib_module_names", ())))
        actions.append(row)
        hashes.setdefault(x["sha256"], x["path"])
    return dict(mode="READ_ONLY_PLAN", source=new["source"], baseline=old["source"],
                count=len(actions), actions=actions, writes=0, limitations=[
                    "Python signatures only; dependencies are candidates, not a runtime check.",
                    "No merging or extraction; Git bundles and non-ZIP archives are hashed as opaque files."])
