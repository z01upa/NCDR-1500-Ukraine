"""Generate SHA-256 manifest over the explicitly staged MF004 research files."""
import hashlib
import json
import sys
from pathlib import Path

if __name__ == "__main__":
    root = Path(sys.argv[1])
    rows = {}
    for path in sorted(root.iterdir()):
        if path.name == "SHA256-MANIFEST.json" or not path.is_file():
            continue
        with path.open("rb") as src:
            sha = hashlib.file_digest(src, "sha256").hexdigest()
        rows[path.name] = {"sha256": sha, "bytes": path.stat().st_size}
    print(json.dumps({
        "base_commit": "6c00268ea6423cbab9f8a1bbf7aee814f4fbdb47",
        "release": "NO_GO", "native_session_confirmed": False,
        "manifest_scope": "public research files only; excludes itself, private inputs and binary lab overlay",
        "files": rows,
    }, sort_keys=True, indent=2))
