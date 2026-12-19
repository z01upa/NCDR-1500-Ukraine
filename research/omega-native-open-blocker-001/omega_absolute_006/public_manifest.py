"""Generate or verify hashes for the reviewed, source-only public campaign.
The staging directory must never contain input media, map data, or raw traces.
"""
import argparse
from hashlib import sha256, file_digest
import json
from pathlib import Path

from capture_check import BASE, require

FILENAME = "SHA256-MANIFEST.json"
EXTENSIONS = {".py", ".md", ".json", ".txt", ".sh", ".s", ".S", ".c", ".h", ".log"}
MAX_BYTES = 500_000


def manifest(root):
    rows = {}
    for p in sorted(root.rglob("*")):
        require(not p.is_symlink(), f"symbolic link not publishable: {p.name}")
        if p.is_dir():
            continue
        if p == root / FILENAME:
            continue
        require(p.is_file() and p.suffix in EXTENSIONS
                and 0 <= p.stat().st_size <= MAX_BYTES, f"non-source artifact: {p.name}")
        binary = p.read_bytes()
        require(b"\0" not in binary and not binary.startswith((b"PK\x03\x04", b"7z\xbc\xaf")),
                "binary file not publishable")
        binary.decode("utf-8")
        rows[p.relative_to(root).as_posix()] = {"bytes": len(binary), "sha256": sha256(binary).hexdigest()}
    return {"base": BASE, "release": "NO_GO", "native_acceptance_confirmed": False,
            "scope": "reviewed source, documented contracts and aggregate receipts only", "files": rows}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("folder", type=Path)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    root = a.folder.resolve(strict=True)
    m = manifest(root)
    if a.check:
        p = root / FILENAME
        require(m == json.loads(p.read_text(encoding="utf-8")), "public source manifest mismatch")
        with p.open("rb") as file:
            print(f"{len(m['files'])} files verified: {file_digest(file, 'sha256').hexdigest()}")
    else:
        print(json.dumps(m, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
