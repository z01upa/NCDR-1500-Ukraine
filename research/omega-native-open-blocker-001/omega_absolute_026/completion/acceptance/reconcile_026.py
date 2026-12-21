"""Verify inherited evidence and protected history without promoting any gate."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

C = Path("research/omega-native-open-blocker-001")
OLD = C / "omega_absolute_025"
FIRST = C / "omega_absolute_026"
PIN25 = "733822af890e0636ee65020ea46c6a6c63a920cf"
PIN26 = "b27d33a686edad8e7ce63d74c699a480a9f6f0ba"
MATRIX_SHA = "ce16acd98293f32be9a273657b8a3930ea5b025061af3ecd56e83e16e970dd94"

def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()

def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()

def inventory(root, relative):
    folder = root / relative
    contents = (folder / "SHA256-MANIFEST.txt").read_text()
    seen = set()
    for line in contents.splitlines():
        sha, filename = line.split("  ", 1)
        name = Path(filename)
        path = folder / name
        if name.is_absolute() or ".." in name.parts or name in seen:
            raise ValueError("invalid manifest path")
        seen.add(name)
        if not path.is_file() or digest(path) != sha:
            raise ValueError("manifest mismatch: " + str(name))
    if not seen:
        raise ValueError("empty manifest")
    return len(seen)

def check(root, extension=None):
    if git(root, "rev-parse", PIN26 + "^") != PIN25:
        raise ValueError("unexpected original O26 ancestry")
    changed = git(root, "diff", "--name-only", PIN25, PIN26).splitlines()
    if not changed or any(not p.startswith(str(FIRST) + "/") for p in changed):
        raise ValueError("original O26 changed protected history")
    if extension:
        if git(root, "rev-parse", extension + "^") != PIN26:
            raise ValueError("unexpected continuation ancestry")
        prefix = str(FIRST / "completion") + "/"
        paths = git(root, "diff", "--name-only", PIN26, extension).splitlines()
        if not paths or any(not p.startswith(prefix) for p in paths):
            raise ValueError("continuation changed protected history")
    matrix = root / OLD / "master/ACCEPTANCE-MASTER.json"
    if digest(matrix) != MATRIX_SHA:
        raise ValueError("historical matrix modified")
    gates = json.loads(matrix.read_bytes())["gates"]
    historical = sorted({v for g in gates.values() for v in g["mapped_historical_gate_ids"]})
    if len(gates) != 31 or historical != list(range(1, 18)):
        raise ValueError("lost a historical requirement")
    return dict(
        base=PIN25, initial_026=PIN26, original_paths=len(changed),
        verified_files={str(p.name): inventory(root, p) for p in (OLD,FIRST)},
        matrix_sha256=MATRIX_SHA, criteria=len(gates), historical_gates=historical,
        unchanged_status_by_criterion={k:v["current_status"] for k,v in sorted(gates.items())},
        new_full_native_gates=0, status="BLOCKER 001 / NO_GO",
        note="Checks archived bytes, not a fresh H26 or OEM execution.")

if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout",type=Path); p.add_argument("--extension")
    a=p.parse_args()
    print(json.dumps(check(a.checkout,a.extension),ensure_ascii=False,indent=2,sort_keys=True))
