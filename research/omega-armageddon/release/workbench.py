"""Isolated software checks; no device operation or road-ready output."""
import argparse
import json
import shutil
from hashlib import file_digest
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]

def verify_manifest(root):
    manifest = root / "SHA256SUMS"
    rows = manifest.read_text(encoding="utf-8").splitlines()
    if not rows:
        raise ValueError("empty manifest")
    listed = set()
    for row in rows:
        digest, sep, name = row.partition("  ")
        rel = Path(name)
        if (not sep or not re.fullmatch("[0-9a-f]{64}", digest) or
            not name or rel.is_absolute() or ".." in rel.parts or
            name == "SHA256SUMS" or name in listed):
            raise ValueError("invalid manifest entry")
        file = root / rel
        if any(p.is_symlink() for p in (file, *file.parents) if p != root and root in p.parents):
            raise ValueError("symlink in manifest")
        with file.open("rb") as stream:
            if file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError("checksum mismatch: " + name)
        listed.add(name)
    actual = {str(p.relative_to(root)) for p in root.rglob("*")
              if p.is_file() and p != manifest}
    if actual != listed:
        raise ValueError("unlisted or missing files")
    return len(listed)

def test_dir(folder):
    code = ("import sys,unittest;"
            "sys.path.insert(0,sys.argv[1]);"
            "suite=unittest.defaultTestLoader.discover(sys.argv[1]);"
            "r=unittest.TextTestRunner(verbosity=1).run(suite);"
            "sys.exit(not r.wasSuccessful() or not r.testsRun)")
    subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code, str(folder)],
                   cwd=folder, check=True, timeout=180)

def run(path, *args):
    subprocess.run([sys.executable, "-I", "-S", "-B", str(path), *map(str,args)],
                   cwd=path.parent, check=True, timeout=240)

def checksum(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()

def compile_labs(root, osm, graphics, pois, out):
    # Each reader checks its own primary input. Never bind these as one city revision.
    if out.exists() or out.is_symlink():
        raise FileExistsError(out)
    sources = {"osm":osm,"graphics":graphics,"pois":pois}
    pins = {k:checksum(v) for k,v in sources.items()}
    with TemporaryDirectory() as temp:
        stage = Path(temp)
        run(root/"factory"/"build.py", osm, stage/"roads")
        run(root/"factory"/"build.py", osm, stage/"roads", "--verify")
        run(root/"fea"/"factory.py", "build", graphics, stage/"Geometry.NON_DRIVABLE.fealab")
        run(root/"pdx"/"poi.py", pois, stage/"Points.NON_DRIVABLE.pdxlab")
        if pins != {k:checksum(v) for k,v in sources.items()}:
            raise ValueError("primary source changed during build")
        receipt = {
            "status":"NO_GO", "cross_resource_bound":False, "native_accepted":False,
            "scope":"THREE_INDEPENDENT_LAB_OUTPUTS",
            "primary_sha256": pins,
            "output_sha256": {str(p.relative_to(stage)):checksum(p) for p in sorted(stage.rglob("*")) if p.is_file()},
        }
        out.mkdir()
        for p in stage.iterdir():
            shutil.move(str(p), out/p.name)
        # Written last. An interrupted publication does not have a receipt.
        with (out/"WORKBENCH.json").open("x", encoding="utf-8") as stream:
            json.dump(receipt, stream, sort_keys=True, indent=2)
            stream.write("\n")
    return receipt

def inventory(root):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("invalid workbench output directory")
    files = {}
    directories = set()
    for item in sorted(root.rglob("*")):
        name = item.relative_to(root).as_posix()
        if item.is_symlink():
            raise ValueError("symlink in workbench output: " + name)
        if item.is_dir():
            directories.add(name)
        elif item.is_file():
            files[name] = checksum(item)
        else:
            raise ValueError("nonregular workbench output: " + name)
    return files, directories

def verify_build(root, osm, graphics, pois, out):
    """Verify an existing artifact by clean source recompilation, not receipt trust."""
    observed = inventory(out)
    if "WORKBENCH.json" not in observed[0]:
        raise ValueError("missing workbench receipt")
    with TemporaryDirectory() as temp:
        rebuilt = Path(temp)/"rebuilt"
        expected = compile_labs(root, osm, graphics, pois, rebuilt)
        if observed != inventory(rebuilt) or observed != inventory(out):
            raise ValueError("workbench receipt or output differs from source rebuild")
    return expected

def sample(root):
    with TemporaryDirectory() as tmp:
        outputs = [Path(tmp) / str(i) for i in range(2)]
        receipts = [compile_labs(root, root/"factory"/"smoke.osm", root/"fea"/"sample.geojson",
                                 root/"pdx"/"sample.json", o) for o in outputs]
        if receipts[0] != receipts[1]:
            raise ValueError("independent lab rebuild differs")
        print("Two source builds matched:",len(receipts[0]["output_sha256"]), "output digests")

if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=["verify","test","sample","build","verify-build","release"])
    p.add_argument("inputs", nargs="*", type=Path)
    a=p.parse_args()
    if len(a.inputs) != (4 if a.command in ("build","verify-build") else 0):
        p.error("build and verify-build require SOURCE.osm GRAPHICS.geojson POI.json OUTPUT_DIRECTORY")
    if a.command=="release":
        print("NO_GO: software laboratory tools cannot grant native or road acceptance")
        sys.exit(3)
    if (ROOT/"SHA256SUMS").is_file():
        print("Verified packaged files:",verify_manifest(ROOT),flush=True)
    elif a.command=="verify":
        p.error("run verify from the extracted TOOLS archive")
    if a.command=="test":
        for name in ("fea","pdx","s8","iof","native","factory","release","coincident","transport_source","address_joint","mp0_crosswalk","address_source","residual","address_factory"):
            if any((ROOT/name).glob("test_*.py")):
                test_dir(ROOT/name)
    if a.command=="sample":
        sample(ROOT)
    if a.command=="build":
        compile_labs(ROOT, *(p.absolute() for p in a.inputs))
    if a.command=="verify-build":
        verify_build(ROOT, *(p.absolute() for p in a.inputs))
        print("Existing workbench output matches clean source rebuild")
    print("Laboratory scope only; NO_GO")
