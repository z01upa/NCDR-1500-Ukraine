"""Fingerprint reviewed text outputs only, not original media or private experiments."""
import argparse
import hashlib
import json
from pathlib import Path

BASE = "d5d0c757b608987c272a46f439a170fe76117e85"
MANIFEST = "SHA256-MANIFEST.json"
TEXT = {".py", ".md", ".json", ".txt", ".sh", ".S", ".s", ".c", ".h", ".ld", ".log", ".osm", ".tsv", ".csv", ".patch", ".cmd", ".SHA256", ".asm"}


def build(root):
    files = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"symlink: {path.name}")
        if path.is_dir() or path == root / MANIFEST:
            continue
        if not path.is_file() or path.suffix not in TEXT or path.stat().st_size > 500000:
            raise ValueError(f"not reviewed text: {path.name}")
        contents = path.read_bytes()
        contents.decode("utf-8", errors="strict")
        if b"\0" in contents:
            raise ValueError(f"non-text output: {path.name}")
        files[path.relative_to(root).as_posix()] = {
            "bytes": len(contents), "sha256": hashlib.sha256(contents).hexdigest()
        }
    return {
        "base": BASE, "scope": "authored code, public references and aggregate receipts",
        "release": "NO_GO", "native_acceptance": False, "files": files,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    data = build(root)
    if args.check:
        if data != json.loads((root / MANIFEST).read_bytes()):
            raise ValueError("manifest mismatch")
        print(f'{len(data["files"])} files verified')
    else:
        print(json.dumps(data, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
