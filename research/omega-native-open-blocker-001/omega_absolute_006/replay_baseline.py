"""Reverify the exact MF005 frozen baseline without editing any old folder."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from capture_check import BASE, require


PREFIX = Path("research/omega-native-open-blocker-001")
MANIFESTS = {
    "omega_absolute_005": "5ae2604d331e91216493a2113e4da65bfd734d7fb49001aa18a8db336a4c2f20",
    "map_factory_003": None, "map_factory_004": None,
}
SUITES = {"map_factory_003": 50, "map_factory_004": 52, "omega_absolute_005": 115}
ARCHIVE = "65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039"
ROM = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
OUTPUTS = {
    "MF005.NON_DRIVABLE.MP0.lab": "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13",
    "MF004-FEA-FORMAT-FIELDS-ONLY.NON_DRIVABLE.fealab":
    "eecf41157a40f9e2d410ba57b5536fbf913c31feaa1f75dd2234fd52db9710f8",
}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def command(args, **kwargs):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **kwargs)
    require(result.returncode == 0, result.stdout)
    return result.stdout


def source_guard(repo, phase):
    head = command(["git", "-C", repo, "rev-parse", "HEAD"]).strip()
    require(head == BASE, "checkout is not the exact OMEGA 005 base")
    status = command(["git", "-C", repo, "status", "--porcelain", "--untracked-files=no"])
    require(status == "", f"{phase}: tracked baseline differs from checkout")


def manifest_guard(repo):
    results = {}
    for folder, pinned in MANIFESTS.items():
        directory = repo / PREFIX / folder
        p = directory / "SHA256-MANIFEST.json"
        stamp = digest(p)
        require(not pinned or stamp == pinned, "wrong frozen manifest")
        files = json.loads(p.read_text())["files"]
        for name, row in files.items():
            f = Path(name)
            require(not f.is_absolute() and ".." not in f.parts, "bad frozen manifest member")
            path = directory / f
            require(path.stat().st_size == row["bytes"] and digest(path) == row["sha256"],
                    f"manifest member differs: {name}")
        results[folder] = {"manifest_sha256": stamp, "members": len(files)}
    return results


def replay(repo, archive, rom, log_dir):
    repo, archive, rom = map(Path.resolve, (repo, archive, rom))
    source_guard(repo, "before")
    manifests = manifest_guard(repo)
    require(digest(archive) == ARCHIVE and digest(rom) == ROM, "input archive or ROM does not match")
    log_dir.mkdir(exist_ok=False)
    base = repo / PREFIX
    runs = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for seed in (881, 1223):
            out = tmp / f"seed-{seed}"
            out.mkdir()
            env = dict(os.environ, PYTHONHASHSEED=str(seed), MF005_REPO=str(repo),
                       MF004_REPO=str(repo), PYTHONDONTWRITEBYTECODE="1")
            start = [sys.executable, "-B"]
            m, f = (out / name for name in OUTPUTS)
            compile_mp0 = command([*start, base / "omega_absolute_005" / "mp0_full_candidate.py",
                                   "build", "--repo", repo, "--output", m], env=env)
            compile_fea = command([*start, base / "map_factory_004" / "fea_mf4.py",
                                   "build", "--repo", repo, "--transaction-zip", archive,
                                   "--addressed-rom", rom, "--output-directory", out], env=env)
            hashes = {p.name: digest(p) for p in (m, f)}
            require(hashes == OUTPUTS, "regression artifact bytes differ")
            env["OMEGA005_TEST_INPUTS"] = json.dumps(list(map(str, (archive, m, f))))
            since = {}
            for suite, expected in SUITES.items():
                log = command([*start, "-m", "unittest", "-q"], cwd=base / suite, env=env)
                require(re.search(rf"(?m)^Ran {expected} tests in ", log) and
                        re.search(r"(?m)^OK$", log) and "skipped" not in log,
                        f"unexpected regression run {suite}: {log}")
                (log_dir / f"{seed}-{suite}.txt").write_text(log, encoding="utf-8")
                since[suite] = expected
            runs.append({"hash_seed": seed, "outputs": hashes, "tests": since,
                         "builder_receipts": [hashlib.sha256(log.encode()).hexdigest()
                                              for log in (compile_mp0, compile_fea)]})
        for name in OUTPUTS:
            a, b = [tmp / f"seed-{r['hash_seed']}" / name for r in runs]
            require(a.read_bytes() == b.read_bytes(), "two full artifacts differ")
        require(runs[0]["builder_receipts"] == runs[1]["builder_receipts"], "compiler receipts differ")
    source_guard(repo, "after")
    require(manifest_guard(repo) == manifests, "frozen source hashes changed during replay")
    return {"base": BASE, "release": "NO_GO", "distinct_tests_per_run": sum(SUITES.values()),
            "archive_sha256": ARCHIVE, "addressed_rom_sha256": ROM,
            "frozen_manifests": manifests, "replays": runs, "scope": "offline/regression",
            "native_acceptance_claim": False}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--archive", type=Path, required=True)
    ap.add_argument("--addressed-rom", type=Path, required=True)
    ap.add_argument("--log-dir", type=Path, required=True)
    a = ap.parse_args()
    print(json.dumps(replay(a.repo, a.archive, a.addressed_rom, a.log_dir), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
