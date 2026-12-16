"""Independent lower bound on optical data frames; never certifies fit."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat

def sizing(root, expected):
    if not root.is_dir() or root.is_symlink() or not expected:
        raise ValueError("invalid or empty resource bundle")
    actual = {}
    for entry in root.rglob("*"):
        if entry.is_symlink():
            raise ValueError("symlink is not a resource")
        if entry.is_dir():
            continue
        if not stat.S_ISREG(entry.lstat().st_mode):
            raise ValueError("resource must be a regular file")
        actual[entry.relative_to(root).as_posix()] = entry
    if set(actual) != set(expected):
        raise ValueError("resource allowlist mismatch")
    rows = []
    for name, path in sorted(actual.items()):
        digest = hashlib.sha256()
        size = 0
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1048576), b""):
                digest.update(block)
                size += len(block)
        if not re.fullmatch(r"[a-f0-9]{64}", expected[name]) or digest.hexdigest() != expected[name]:
            raise ValueError("hash mismatch for " + name)
        rows.append(dict(path=name, sha256=digest.hexdigest(), bytes=size,
                         minimum_data_frames=(size+2047)//2048))
    frames = sum(row["minimum_data_frames"] for row in rows)
    return dict(resources=rows, separate_file_extent_model=True,
                minimum_data_frames=frames, corresponding_raw_data_bytes=frames*2352,
                excluded_overhead=["descriptors","directories","path_tables","padding","session"],
                fit_verified=False, media_status="NO_GO")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("trusted_allowlist", type=Path, help="JSON path-to-SHA256 mapping anchored outside bundle")
    a=p.parse_args()
    try:
        print(json.dumps(sizing(a.root, json.loads(a.trusted_allowlist.read_text())), sort_keys=True))
    except (ValueError, OSError, TypeError) as ex:
        p.error(str(ex))

if __name__ == "__main__":
    main()
