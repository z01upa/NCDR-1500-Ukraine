"""Read-only regression for frozen 947b release boundaries; no deploy."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile


def validate(matrix, receipt):
    roster = set("MP0 RD CTY CT CL RT RL IOF IL FEA PDX ZONE.CFG".split())
    strict, offline, missing = map(set, (matrix["strict"], matrix["offline"], matrix["missing"]))
    if strict != {"MP0", "CTY", "ZONE.CFG"} or len(offline) != 9 or not strict <= offline <= roster:
        raise ValueError("unexpected stage roster")
    if missing != roster - strict or set(receipt["missing"]) != missing:
        raise ValueError("missing roster mismatch")
    if receipt["mp0"] != matrix["mp0_sha256"] or receipt["staged"] != len(strict):
        raise ValueError("revision or staged-count mismatch")
    if matrix["overall"] != "NO_GO" or matrix["native_accepted"] != []:
        raise ValueError("promotion is out of scope")
    if receipt["release"] != "NO_GO" or receipt["native_accepted"] != 0 or receipt["release_allowed"] or receipt["mountable"]:
        raise ValueError("unearned promotion")


def zip_bytes(path):
    with ZipFile(path) as z:
        members = [n for n in z.namelist() if not n.endswith("/")]
        if len(members) != len(set(members)):
            raise ValueError("duplicate ZIP members")
        return {n: z.read(n) for n in members}


def checked_delta(path):
    archive = zip_bytes(path)
    sums = archive.pop("SHA256SUMS").decode().splitlines()
    expected = {}
    for line in sums:
        key, name = line.split("  ", 1)
        if not re.fullmatch("[0-9a-f]{64}", key) or name.removeprefix("./") in expected:
            raise ValueError("invalid checksum entry")
        expected[name.removeprefix("./")] = key
    if expected != {k: hashlib.sha256(v).hexdigest() for k, v in archive.items()}:
        raise ValueError("delta checksum mismatch")
    return archive


def run(baseline, delta, factory):
    matrix = json.loads(Path(__file__).with_name("GATES.json").read_text())
    supplement = checked_delta(delta)
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        baseline_files = {Path(k).name: v for k, v in zip_bytes(baseline).items() if "/baseline/" in k}
        if len(baseline_files) != 6:
            raise ValueError("unexpected number of strict baseline files")
        for k, v in baseline_files.items():
            (root / k).write_bytes(v)

        def call(mode, code):
            p = subprocess.run(
                ["bash", str(factory), "lab-final-execution", mode, str(root)],
                env=dict(os.environ, PYTHON=sys.executable), capture_output=True,
            )
            if p.returncode != code:
                raise ValueError(f"{mode}: expected rc {code}, got {p.returncode}")
            return json.loads(p.stdout) if code != 2 else None

        receipt = call("verify", 0)
        if receipt != call("release", 3):
            raise ValueError("verify/release disagree")
        validate(matrix, receipt)
        failures = []
        for k, v in supplement.items():
            if k.startswith("offline-supplements/") and k.endswith((".ziplab", ".pdxlab")):
                dest = root / Path(k).name
                dest.write_bytes(v)
                call("verify", 2)
                call("release", 2)
                failures.append(dest.name)
                dest.unlink()

        # Evidence alone may be genuine lab evidence, but it is not a transaction entry.
        dest = root / "detached_lab_evidence.json"
        dest.write_bytes(supplement["release/RELEASE.json"])
        call("verify", 2)
        call("release", 2)
        failures.append(dest.name)
        dest.unlink()
        if call("release", 3) != receipt:
            raise ValueError("baseline altered by regressions")

    return {"strict": 3, "offline": 9, "native": 0, "status": "NO_GO",
            "delta_members_verified": len(supplement), "promotion_rejections": sorted(failures),
            "tests_claim_native_runtime": False}


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__)
    for name in ("baseline", "delta", "factory"):
        a.add_argument(name, type=Path)
    ns = a.parse_args()
    print(json.dumps(run(ns.baseline, ns.delta, ns.factory), indent=2, sort_keys=True))
