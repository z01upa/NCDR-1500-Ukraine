#!/usr/bin/env python3
"""Rerun exact-input CLI refusal controls without modifying the frozen inputs."""
from argparse import ArgumentParser
import json
from pathlib import Path
from shutil import copyfile
import subprocess
import sys
from tempfile import TemporaryDirectory

from s8_layout_012 import HELD_GRAPH, HELD_MANIFEST, SUFFIX, digest, file_digest, need, pretty


def experiment(repo, modules, benelux, held):
    worker = Path(__file__).with_name("s8_layout_012.py")
    prefix = [sys.executable, "-B", str(worker), "--repo", str(repo), "--modules", str(modules)]
    good = "7184=" + str(benelux)
    manifest = (held / "FULL-CHAIN-009.json").read_bytes()
    need(digest(manifest) == HELD_MANIFEST, "negative harness requires exact H26 manifest")
    graph = Path(json.loads(manifest)["current"]["physical_graph_path"])
    with (held / graph).open("rb") as f:
        need(file_digest(f, "sha256").hexdigest() == HELD_GRAPH, "negative harness requires exact H26 MP0")

    with TemporaryDirectory(prefix="omega012-s8-negative-") as folder:
        root = Path(folder)
        bad = root / "changed.NON_DRIVABLE"
        bad.mkdir()
        (bad / "FULL-CHAIN-009.json").write_bytes(manifest)
        (bad / graph).parent.mkdir(parents=True, exist_ok=True)
        copyfile(held / graph, bad / graph)
        with (bad / graph).open("r+b") as f:
            f.seek(-1, 2)
            last = f.read(1)[0]
            f.seek(-1, 2)
            f.write(bytes((last ^ 1,)))
            f.seek(0)
            altered = file_digest(f, "sha256").hexdigest()
        need(altered != HELD_GRAPH, "negative graph control did not change")

        def reject(name, more, message):
            dest = root / (name + SUFFIX)
            result = subprocess.run(prefix + more + ["--private-output", str(dest)],
                                    capture_output=True, timeout=120)
            need(result.returncode == 2 and not result.stdout and not dest.exists() and
                 result.stderr == ("S8 012 refused: " + message + "\n").encode("ascii"),
                 "exact refusal did not happen as expected: " + name)
            return {"exit": result.returncode, "message": message, "stdout_bytes": 0,
                    "private_output_created": False}

        wrong = reject("wrong-original", ["--original", "7186=" + str(benelux)],
                       "wrong original edition ISO")
        mixed = reject("same-manifest-different-MP0", ["--original", good, "--held", str(bad)],
                       "H26 physical graph does not match capsule")
        mixed["mutated_input_sha256"] = altered
        dest = root / ("existing" + SUFFIX)
        dest.mkdir()
        (dest / "sentinel").write_bytes(b"keep")
        result = subprocess.run(prefix + ["--original", good, "--private-output", str(dest)],
                                capture_output=True, timeout=120)
        message = "require a fresh private decoded-parcel output path"
        need(result.returncode == 2 and not result.stdout and
             result.stderr == ("S8 012 refused: " + message + "\n").encode("ascii") and
             sorted(p.name for p in dest.iterdir()) == ["sentinel"] and
             (dest / "sentinel").read_bytes() == b"keep", "must not alter previous experiment")
        existing = {"exit": result.returncode, "message": message, "stdout_bytes": 0,
                    "existing_directory_untouched": True}
    return {"schema": "omega012-S8-exact-input-cli-refusals-v1", "wrong_edition": wrong,
            "mixed_H26_physical_identity": mixed, "existing_target": existing}


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    for x in ("repo", "modules", "benelux", "held"):
        p.add_argument("--" + x, type=Path, required=True)
    a = p.parse_args()
    sys.stdout.buffer.write(pretty(experiment(a.repo, a.modules, a.benelux, a.held)))
