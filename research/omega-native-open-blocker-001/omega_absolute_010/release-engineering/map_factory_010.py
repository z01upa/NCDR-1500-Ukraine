#!/usr/bin/env python3
"""Build and replay the held map plus exact original component controls; no media output."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile


TREE = Path("research/omega-native-open-blocker-001")
HERE = Path(__file__).resolve().parent
CAMPAIGN = HERE.parent
REVS = {
    "007": "547ae45cc486e1aa4175e2dacd371287b5d22064",
    "008": "bb77e78e59eed93179345b1d4cd2a11f5c69a387",
    "009": "8768613593da0e81b8aa71d5d656eb06712d28c3",
}
SCHEMA = "omega010-one-command-replay-v1"
NO_GO = "BLOCKER 001 / NO_GO"
H26_REPORT = "FULL-CHAIN-009.json"
H26_MANIFEST = "e1c91063d59abf4749d0c998e1da2b7e4da6ff12c7ac87fa574b53b68f48b917"
BASE_MANIFEST = "e44a79e925909ce08bdde959c798cb220e83631ba87c1da3fd400ff8407516bb"
ACCEPTANCE_PIN = "02445f3766d6b49f6b1e1408c6c8fecb08bb7935cb3bf027fbc2dc07084dc965"
MP0 = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
FEA = "26f07286a00963867ea1ed057cc3c73ca1532f47c7c5ea0a9b22136ed78b8119"
PAIR_SHA = "231fa5114d07ef91a81435e56a15f749315e881820707a48a40eea6506f4d6cd"
INPUTS = {
    "h26_zip": (18791506, "a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36"),
    "mf002_zip": (11637626, "65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039"),
    "benelux": (281085952, "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"),
    "rom": (17874468, "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"),
    "rom_map": (100153, "e73f879b00b8ec4e042163075df0bc0c4304c32b28815e67b2f99ba775d28738"),
}
MODULE_SHA = "284a6230a1a03167fc3d7d9b3782296e0d7d6e2a306948054d4e4e3c0386e0fb"
MATRIX = "ACCEPTANCE-008-FROZEN.json"
REPORT = "FULL-CHAIN-010.json"
MARKER = "NOT-INSTALLABLE.txt"
FACTORY_009 = "release-engineering/map_factory_009.py"
PAIR_RECORDS = {
    "GEO-BASIS.NON_DRIVABLE.mp0lab": MP0,
    "GRAPH-DISPLAY.NON_DRIVABLE.fealab": FEA,
    "GRAPH-DISPLAY-RECEIPT.json": "7ba008dec810349ab1a9155248c4692b4cb746f2a608a087db309f26d810c292",
}
STOCK_PLANE = "atlas/stock_shared_plane_mf9.py"
STOCK_PNG = {
    "atlas-h26": "b7f47857fc87f50e9769dc9dfc41fc7919c002ba7dc66394d71e85cde00a3d1b",
    "atlas-stock": "052c22f510864459a777c8a87ad9f22389617da89a6626822b8050e7924beaee",
}


CURRENT_CODE = {
    "mp0-s10/s10_common_010.py": "06d61518e504c1f1195a4b44ba320214446629fdf62356e9b481c9402ffe20ff",
    "mp0-s10/s10_mp0_010.py": "2d37b31ba46496813516269cb6ecad18088e879fba658c8a3853e2731cc21d87",
    "mp0-s10/s10_readback_010.py": "150cd6a82b1aee0eb8bea9e7367b2ddc30f1535b35f5ae84e3af2d089c84b429",
    "address-resources/pdx_pack_010.py": "77239095364f650e7ddd299291f2eccd7ae0591edffaa4bbbd8a197df1401d16",
}
GRAPH_PROOF = "8fc1fe1220be37e06606a616f29eacffc462cb35ff1a90d9d188956162e54adc"
GRAPH_READBACK = "ffe0c4a22032e5915724d30f6847e1274a3cae546bb7fd3568878cda553358a3"
GRAPH_PRODUCT = "b8746350761463d7892da5d7945e10cbc1738bb4f03a7bc5def061f7fe861a9c"
GRAPH_ATOMS = "0f0ba020531f2e43b72672933102a9378a569d50b22324b4acc139dbaddab9de"
PDX_PROOF = "7f56fb384e1dfb383aa3252d4245f0622a420573976fe2706eff210150b9d631"
ORIGINAL_PDX = "40e21b32ecf63790e93cff080601e60b949e162287abe120d8e2a0a0059d7726"
GRAPH_NATIVE = "6ce792ec13503a7669b354b4881e439226dd90ebf3e47c7d8331dc2609897096"
LEGACY_TURNS = "7a059a463587b557edb51eb01344bff0037227134bd127d7f71e760fcf0a8ad0"
TURN_PROOF = "85c49947f078d1e17e3850b3d2cf02b7e35688c01a774a1ae720100e133d9fd2"
QEMU = "ed81093a5dd25410ee2afbeb39dd6ace2699752316879383835c2b5eb2afeecd"
ATLAS_010 = "atlas-storage/atlas_pipeline_010.py"
PROJECT_010 = "address-resources/pdx_author_projection_010.py"
PROJECT_PROOF = "7ac3c2cea26bb71a4f4b16964bbb96891e2493af74e9dc6ae6d8474c7ab9e3b9"
GFX_PROOF = "1f5c7be306ed25f88a956fd0eb488a2efc363bb90ce9571d3a23031b1da0c10a"
COST_PROOF = "07d021713b304e93bf51dfcb01df677ccd10e6f2dd05bf0748b7064657f83e4b"
IOFIL_PROOF = "ac04980a5c2db757f94ddf054c182643cc37d4cdd920a63c292d694d9e518077"
CORE_PROOF = "59e4aa92bda8bdad98181012ca348c56578960c4a3990a753acc3fb101cfbff4"
NAV_PROOF = "5cfb7176d6d2b61aa97dfbd392eecb1df2a143ca061b00a84c383c9182169389"
CAMPAIGN_CODE = {
    "address-resources/il_iof_rebuild_010.py": "87fc2d542b48b102f2438462b314224047b3452ddc05bf8b586792ab73638461",
    PROJECT_010: "07eb57a9d798899582e1061eeae4d7cb191f94e39de41b47f85bcbe5c778938c",
    "system-core/qemu_core_010.py": "7d5c9158ab1bcbd7e5e414b294e476fae4d40633d079f9a67c26b4f1e6a0e367",
    "system-core/system_core_010.py": "d887597900e50a32f886af32e54a98ab6e1e1c1b3bba52873b59eaa4e605dd65",
    "navigation/author_turn_hold_010.py": "e1090a7f937bcc222079844da75b61fd83b2c8fa66b955b94dcdc73781f1d1ad",
    "navigation/native_address_chain_010.py": "9d4d2860f9d09c0d27d67fdbf3844844c11f8344fdb604414596a2782eb64fed",
    "navigation/native_navigation_010.py": "d3cef1bb733174e8e41bb0c6a12d807a4cd0d37edd4df1eaedac8f4fd44f7c27",
    "navigation/turn_filter_010.py": "f042061e17e1dd9f67e4c6eaf9c39e1fb604e292b2f65bb594cbaae818be5593",

    "mp0-s10/s10_reissue_turns_010.py": "097ffe1dd1975b17a1a6b3d20ea275acf739a4d51712d27760c937f33987cac0",
    ATLAS_010: "91c87009e64e3dad88ff30f8694d58d2fde9148d5a21c484cd720300df14f7d7",
    "atlas-storage/optical_extent_010.py": "8ae998d0b2a311516e315f97e64df53d32c4170dca5802859fd1dc0850bda8a4",
    "atlas-storage/gfx_runtime_boundary_010.py": "ad9d172b3249143d7719d8c70c1014b6323a691f49034ae3b0a54ec96e41666c",
    "mp0-s10-cost/s10_cost_boundary_010.py": "3fe9596fc6350850b438711a06dcf76e62e9e50bc3cdf0f6b4dac17f27a09344",
    "atlas-storage/native_polygon_010.py": "6ab0a0408816af99ae40bcc01a82709ed4d5280f033449670feb721a462f5d2c",
}
ATLAS_PROOFS = {
    "atlas-010-original": "0b0739d1c0faf0024572136e4c5fcb2b5c584780f8c0370541f112ab3f930aa0",
    "atlas-010-kharkiv": "326705208a949cdebc4bdca19ff9ad69b3ed155697f0cb25b8486188e8d714ec",
    "atlas-010-pisochyn": "447e609ae174041b68b307b67d36af87ae052bd55251908c0190b687777a7feb",
}


class Refused(ValueError):
    """A replay prerequisite did not match; no result is published."""


def require(ok, message):
    if not ok:
        raise Refused(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def stable_json(data):
    return (json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode()


def reject_pairs(pairs):
    d = {}
    for key, value in pairs:
        require(key not in d, "duplicate JSON keys")
        d[key] = value
    return d


def reject_constant(token):
    raise Refused("nonfinite JSON constant: " + token)


def parse(raw):
    data = json.loads(raw, object_pairs_hook=reject_pairs, parse_constant=reject_constant)
    require(type(data) is dict, "expected JSON object")
    return data


def plain(path):
    p = Path(os.path.abspath(path))
    require(not any(x.is_symlink() for x in (p, *p.parents)), "symbolic path is not a replay input")
    return p


def record(path, limit, keep=False):
    p = plain(path)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    h = hashlib.sha256()
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 < st.st_size <= limit,
                "not a bounded unique file: " + p.name)
        if keep:
            data = f.read(limit + 1)
            h.update(data)
            size = len(data)
        else:
            data = None
            size = 0
            for block in iter(lambda: f.read(1024**2), b""):
                size += len(block)
                require(size <= limit, "file grew while reading: " + p.name)
                h.update(block)
        end = os.fstat(f.fileno())
    require((st.st_size, st.st_mtime_ns, st.st_ctime_ns) == (size, end.st_mtime_ns, end.st_ctime_ns),
            "file changed during read: " + p.name)
    return {"bytes": size, "sha256": h.hexdigest()}, data


def verified(path, expected, size=None):
    row, raw = record(path, size if size is not None else 2**21, keep=size is None)
    require(row["sha256"] == expected and (size is None or row["bytes"] == size),
            "wrong pinned input: " + Path(path).name)
    return row, raw


def path_key(key):
    return type(key) is str and len(key) < 300 and all(
        x not in (".", "..") and re.fullmatch(r"[A-Za-z0-9_.+-]{1,128}", x)
        for x in key.split("/")
    )


def inventory(root, skip=()):
    root = plain(root)
    require(root.is_dir(), "missing private replay directory")
    dirs = []
    files = {}
    for p in sorted(root.rglob("*")):
        name = p.relative_to(root).as_posix()
        require(len(dirs) + len(files) < 2000 and path_key(name) and not p.is_symlink(),
                "untrusted replay tree member")
        if name in skip:
            continue
        if p.is_dir():
            dirs.append(name)
        else:
            files[name] = record(p, 128*1024**2)[0]
    return {"directories": dirs, "files": files}


def exact_capsule(capsule):
    require(capsule.name.endswith(".NON_DRIVABLE"), "H26 input must remain held")
    raw = verified(capsule/H26_REPORT, H26_MANIFEST)[1]
    d = parse(raw)
    files = d["inventory"]
    expected_dirs = sorted({str(parent) for k in files for parent in Path(k).parents if str(parent) != "."})
    require(d["lane"] == "h26" and d["installable"] is False and d["gates_promoted"] == []
            and d["current"]["graph_mp0_sha256"] == MP0
            and set(k for k,v in d["roles"].items() if v["this_capsule_binary_held"]) ==
            {"MP0","RT","FEA","RD","CTY","RL","CT","CL"}, "H26 hold scope drift")
    actual = inventory(capsule, skip=(H26_REPORT,))
    require(actual == {"directories": expected_dirs, "files": files}, "H26 membership or bytes differ")
    return d


def git(repo, *args):
    # No checkout or network effects. Ignore reference replacement and diff helpers.
    return subprocess.run(
        ["git", "--no-replace-objects", "--no-optional-locks", "-C", str(repo),
         "-c", "core.fsmonitor=false", *args],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=40,
    ).stdout


def exact_revisions(repos):
    for name, repo in repos.items():
        require(git(repo, "rev-parse", "HEAD").strip().decode("ascii") == REVS[name],
                "wrong immutable source revision: " + name)
        require(not git(repo, "status", "--porcelain=v1", "--untracked-files=all",
                        "--ignored=matching", "--ignore-submodules=none", "--", "research", "src"),
                "local code differs at frozen revision " + name)
    head = repos["009"]/TREE/"omega_absolute_009"
    d = parse(verified(head/"SHA256-MANIFEST.json", BASE_MANIFEST)[1])
    require(len(d["files"]) == 123, "unexpected immutable 009 manifest")
    for name, row in d["files"].items():
        require(path_key(name) and record(head/name, 2**21)[0] == row, "immutable 009 artifact drift")


def atomic_publish(stage, target):
    require(sys.platform.startswith("linux"), "atomic no-replace publication needs Linux")
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    require(rename is not None, "atomic no-replace publication not supported")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(stage), -100, os.fsencode(target), 1):
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))


def absent_output(path):
    require(path.name.endswith(".NON_DRIVABLE") and path.parent.is_dir(), "need .NON_DRIVABLE under an existing parent")
    require(not os.path.lexists(path), "output exists; never overwrite output")


def write_new(path, raw):
    with path.open("xb") as f:
        f.write(raw)


class Replay:
    def __init__(self, a):
        self.a = a
        self.repos = {name: plain(getattr(a, "repo_" + name)) for name in REVS}
        self.paths = {n: plain(getattr(a, n)) for n in (
            "h26_zip","mf002_zip","benelux","decoded","modules")}
        self.paths["rom"] = self.paths["decoded"]/"addressed_image.bin"
        self.paths["rom_map"] = self.paths["decoded"]/"address_map.json"
        self.staged_source = plain(a.capsule) if a.capsule else None
        if a.profile == "campaign":
            require(a.qemu and a.qemu_data, "campaign needs a pinned read-only QEMU toolchain")
            for name in ("qemu","qemu_data"):
                self.paths[name] = plain(getattr(a,name))
            require(self.paths["qemu_data"].is_dir(), "QEMU data directory was not found")
            if a.historic_turns:
                self.paths["historic_turns"] = plain(a.historic_turns)
        else:
            require(not (a.qemu or a.qemu_data or a.historic_turns),
                    "optical and historic-turn inputs only belong to campaign")
        self.code = (CURRENT_CODE | CAMPAIGN_CODE if a.profile == "campaign" else
                     CURRENT_CODE if a.profile == "compiler" else {})
        self.check_current_code()
        exact_revisions(self.repos)
        self.inputs = self.check_inputs()

    def check_current_code(self):
        for name, sha in self.code.items():
            verified(CAMPAIGN/name,sha)

    def check_inputs(self):
        result = {key: verified(self.paths[key], want, size)[0] for key,(size,want) in INPUTS.items()}
        modules = inventory(self.paths["modules"])
        require(len(modules["directories"]) == 154 and len(modules["files"]) == 674 and
                digest(stable_json(modules["files"])) == MODULE_SHA,
                "one or more decoded ROM O32 sections differ")
        result["modules"] = {"files": 674, "directories": 154, "sha256": MODULE_SHA}
        if "qemu" in self.paths:
            result["qemu"] = verified(self.paths["qemu"],QEMU,13965728)[0]
        if "historic_turns" in self.paths:
            result["historic_turns"] = verified(self.paths["historic_turns"],LEGACY_TURNS,147712)[0]
        return result

    def tree(self, version):
        return CAMPAIGN if version == "010" else self.repos[version]/TREE/("omega_absolute_" + version)

    def run(self, version, rel, args, work, expected=None, timeout=720):
        script = self.tree(version)/rel
        code = record(script, 2**20)[0]
        require(version != "010" or self.code.get(rel) == code["sha256"], "code pin drift: " + rel)
        cp = subprocess.run(
            [sys.executable, "-B", "-X", "pycache_prefix="+str(work/"unused-pycache"),
             str(script), *map(str, args)], cwd=work, capture_output=True, timeout=timeout,
        )
        require(cp.returncode == 0, rel + " exited " + str(cp.returncode) + ": " +
                cp.stderr[-700:].decode(errors="replace").strip())
        require(0 < len(cp.stdout) < 4*1024**2 and code == record(script, 2**20)[0],
                "component receipt/code drift: " + rel)
        sha = digest(cp.stdout)
        require(expected is None or sha == expected,
                "observed receipt mismatch: " + rel + ", SHA-256 " + sha)
        return parse(cp.stdout), {"receipt_sha256": sha, "tool_sha256": code["sha256"]}

    def check_pair(self, pair):
        rows = {name: verified(pair/name,want)[0] for name,want in PAIR_RECORDS.items()}
        require(set(p.name for p in pair.iterdir()) == set(PAIR_RECORDS), "unexpected MP0/FEA pair member")
        return rows

    def materialize(self, work):
        checked = work/"h26.NON_DRIVABLE"
        if self.staged_source is not None:
            exact_capsule(self.staged_source)
            shutil.copytree(self.staged_source, checked, symlinks=True)
        else:
            out, _ = self.run("009", FACTORY_009, (
                "build","--lane","h26","--repo",self.repos["008"],
                "--h26-zip",self.paths["h26_zip"],"--mf002-zip",self.paths["mf002_zip"],
                "--output",checked), work)
            require(digest(stable_json(out)) == H26_MANIFEST, "unexpected H26 compiler result")
        exact_capsule(checked)
        pair = work/"atlas-pair.NON_DRIVABLE"
        pair_receipt, measured = self.run("009", FACTORY_009, (
            "prepare-atlas","--capsule",checked,"--output",pair), work)
        # Child stdout is retained as a canonical JSON identity. It was not substituted from Git.
        require(digest(stable_json(pair_receipt)) == PAIR_SHA and
                pair_receipt["source_capsule_manifest_sha256"] == H26_MANIFEST, "Atlas handoff differs")
        require(self.check_pair(pair) == pair_receipt["artifacts"], "wrong actual MP0/FEA handoff")
        return checked, pair, measured["receipt_sha256"]

    def baseline(self, work, pair):
        """Regression adapter, not a new native result; genuine data reaches each child."""
        paths = self.paths
        r7, r8 = (self.repos[r] for r in ("007","008"))
        media, media_proof = self.run("008", "media-intervals/media_intervals_008.py",
            ("--original",paths["benelux"]), work,
            "9bb94e809e1aad189acb2057ca8fc0c8c98bc498cd40852928d36e553444365c")
        storage, storage_proof = self.run("009", "system-storage/storage_chain_009.py",
            (r8,paths["decoded"]), work,
            "292a317f3011c941e46b068ded4dd2dfe75d38c8761d69f79643cc9f2920fd95")
        nav, nav_proof = self.run("009", "navigation/native_pdx_frame_009.py",
            ("--repo",r8,"--frozen007",r7,"--decoded",paths["decoded"],"--modules",paths["modules"],
             "--original",paths["benelux"]), work,
            "5941b5273d72bbcb71f0fee54ae62cd256d2b888b856a2e67e6179fdd37da8a2")
        result = {
            "original-media-intervals": dict(media_proof, scope="readonly files/ISO sectors, not CDFS",
                                             file_extents=media["distinct_shared_file_extents"]),
            "rom-context-boundary": dict(storage_proof, scope="detached stock system prefix, not live W32A"),
            "original-pdx-framing": dict(nav_proof, scope="stock component, not destination transport",
                                         positives=nav["positive_stock_frames"], negatives=nav["negative_stock_frames"]),
        }
        for lane, source_args, expected in (
            ("atlas-h26", ("--held", pair), "873412fe7ed2ee636f3ee5bb3ac201e2eacf158200f2dac5906c3c26370fc240"),
            ("atlas-stock", ("--bnl",paths["benelux"]), "9173bffe4e29127b7be07ff3fffe8306f3c4c524d8f2b288f2294afea06ddd01"),
        ):
            png = work/(lane+".private.png")
            proof, actual = self.run("009", STOCK_PLANE,
                (r8,paths["decoded"],paths["modules"],*source_args,"--private-png",png), work, expected)
            p = proof["component_proof"]
            png_pin = p["private_png_sha256"]
            require(STOCK_PNG[lane] == png_pin and proof["actual_atlas_frame"] is False and
                    proof["actual_native_surface"] is False, "component plane scope/pin drift")
            png_row = verified(png,png_pin)[0]
            result[lane] = dict(actual, scope="offline stock DDI, not live Atlas/CID",
                private_png=png_row, pixels=p["local_final_changed_pixels"],
                alternate_pixels=proof["alternate_component_proof"]["local_final_changed_pixels"])
        return result

    def graph_args(self, work, pair):
        paths = self.paths
        return ("--repo",self.repos["009"],"--archive",paths["mf002_zip"],"--exact-h26",paths["h26_zip"],
                "--modules",paths["modules"],"--candidate",pair/"GEO-BASIS.NON_DRIVABLE.mp0lab",
                "--output",work/"s10-geometry-only.NON_DRIVABLE")

    def compiler(self, work, pair):
        r9 = self.repos["009"]
        paths = self.paths
        separate = work/"s10-geometry-only.NON_DRIVABLE"
        wire = self.graph_args(work,pair)
        graph, show = self.run("010","mp0-s10/s10_mp0_010.py",wire,work,GRAPH_PROOF)
        read, check = self.run("010","mp0-s10/s10_readback_010.py",wire,work,GRAPH_READBACK)
        actual_mp0 = verified(separate/"MAP-S10.NON_DRIVABLE.mp0lab", GRAPH_PRODUCT, 1558948)[0]
        atom_ledger = verified(separate/"ATOMS.NON_DRIVABLE.private.jsonl",GRAPH_ATOMS,6985716)[0]
        verified(separate/"S10-BUILD-010.json",GRAPH_PROOF)
        require(graph["base_mp0_sha256"] == MP0 and graph["carried_resource_names"] == ["MP0"]
                and graph["requires_reissuing_external_physical_key_bindings"] is True
                and read["named_physical_s7"] == 44204 and read["native_accepted"] is False
                and read["mp0_sha256"] == actual_mp0["sha256"]
                and read["atom_bindings_sha256"] == atom_ledger["sha256"], "S10 graph scope drift")

        # This is a bit-exact original re-pack. It is never added to the H26 role tree.
        orig = work/"stock-only.NON_DRIVABLE.original-pdx"
        pdx,out = self.run("010","address-resources/pdx_pack_010.py",
            ("--repo",r9,"--original","7184="+str(paths["benelux"]),
             "--negative-7184","--private-output",orig),work,PDX_PROOF)
        single, = pdx["originals"]
        actual_pdx = verified(orig/"7184.NON_DRIVABLE.zip1lab",ORIGINAL_PDX,9113776)[0]
        require(pdx["authored_pdx_emitted"] is False and pdx["native_provider_executed"] is False
                and single["input"]["original_iso_sha256"] == self.inputs["benelux"]["sha256"]
                and single["rebuilt_sha256"]["physical"] == actual_pdx["sha256"]
                and single["original_physical_exact"] is True,
                "PDX original-only scope/physical bind drift")
        return {
            "s10-graph": dict(show, scope="author MP0 isolated, not a compatible replacement for H26",
                donor_mp0_sha256=MP0, emitted_mp0=actual_mp0, expanded_atom_ledger=atom_ledger,
                shaped_s5=read["curves"], physical_s5=read["physical_s5_records"],
                logical_source_atoms=read["logical_source_atoms"], expanded_atoms=read["expanded_physical_atom_copies"],
                physical_s7=read["named_physical_s7"], old_physical_keys_changed=read["changed_ordinals_from_old_physical_keys"],
                independent_readback=check, no_cross_edition_resources_loaded=True),
            "pdx-original-pack": dict(out, scope="BeNeLux PDX codec replay, never author metadata",
                original_iso_sha256=self.inputs["benelux"]["sha256"], actual_repacked_pdx=actual_pdx,
                primary_rows=single["independent_readback"]["primary_rows"],
                secondary_rows=single["independent_readback"]["secondary_rows"],
                exact_pages=single["physical_page_comparison"]["exact_page_payloads"]),
        }

    def project_h26(self, work, capsule):
        private_deck = work/"h26-pdx-input.NON_DRIVABLE.pdx-source"
        args = ("--repo",self.repos["009"],"--h26",self.paths["h26_zip"],
                "--capsule",capsule,"--output",private_deck)
        deck, deck_proof = self.run("010",PROJECT_010,("build",*args),work,PROJECT_PROOF)
        self.run("010",PROJECT_010,("verify",*args),work,PROJECT_PROOF)
        names = deck["detached_outputs"]
        seen = {name:record(private_deck/name,row["bytes"])[0] for name,row in names.items()}
        require(seen == names and deck["inputs"]["mp0_sha256"] == MP0 and deck["native_pdx_emitted"] is False
                and deck["provider_opened"] is False, "author incidence deck scope/outputs drift")
        receipt = verified(private_deck/"PDX-AUTHOR-PROJECTION-010.json",PROJECT_PROOF)[0]
        require(set(p.name for p in private_deck.iterdir()) == {*names,"PDX-AUTHOR-PROJECTION-010.json"},
                "PDX source component produced an unexpected file")
        return dict(deck_proof, scope="exact H26 incidence candidates, no native PDX records",
                    actual_receipt=receipt, classified=deck["compiled_rows"], held_graph_sha256=MP0)

    def rebuild_original_intersections(self, work):
        table, receipt = self.run("010","address-resources/il_iof_rebuild_010.py",
            ("--repo",self.repos["009"],"--original","7184="+str(self.paths["benelux"]),
             "--negative-7184"),work,IOFIL_PROOF)
        original, = table["originals"]
        require(table["author_iof_il_emitted"] is False and table["native_provider_executed"] is False
                and original["iso_sha256"] == self.inputs["benelux"]["sha256"]
                and all(v["rebuilt_physical_matches"] is True for v in original["sections"].values()),
                "original-only IOF/IL scope drift")
        return dict(receipt, scope="exact original physical IOF+IL re-pack, not author memberships",
                    s4_heads=original["s4_verification"]["distinct_exact_s4_heads"],
                    explicit_rows=original["counts"]["explicit_rows"],
                    implicit_owners=original["counts"]["implicit_owners"],
                    actual_section_sha256={k:v["rebuilt_physical_sha256"] for k,v in original["sections"].items()})

    def atlas_lanes(self, work, pair):
        p, result = self.paths, {}
        for lane, args in (
            ("atlas-010-kharkiv",("--held",pair)),
            ("atlas-010-pisochyn",("--held",pair,"--area","pisochyn-core")),
            ("atlas-010-original",("--benelux",p["benelux"],"--qemu",p["qemu"],"--qemu-data",p["qemu_data"])),
        ):
            png = work/(lane+".private.png")
            proof, trace = self.run("010",ATLAS_010,
                (self.repos["009"],p["decoded"],p["modules"],*args,"--private-png",png),work,ATLAS_PROOFS[lane])
            require(all(proof[k] is False for k in ("actual_atlas_frame","actual_ce_file_handle",
                    "actual_system_surface","cid","live_cdfs_mount")) and proof["gate_promotions"] == [],
                    "unexpected graphics acceptance/scope claim")
            source = proof["source"]
            primary = proof["plane"]
            actual = dict(trace, features=proof["features_within_scope"], pixels=primary["changed_pixels"],
                          alternate_pixels=proof["alternate"]["changed_pixels"],
                          private_png=verified(png,primary["png_sha256"])[0], plane_sha256=primary["plane_sha256"])
            if lane == "atlas-010-original":
                device = source["device"]
                require(source["iso_sha256"] == self.inputs["benelux"]["sha256"] and
                        device["qemu_sha256"] == QEMU and device["read_after_reinsert_identical"] is True and
                        source["stock_native_output_used_for_feature_parse"] is True,
                        "optical suite was not bound to the original/stock-decoded FEA")
                actual.update(scope="ATAPI sectors → detached CDFS copies → deflate → component pixels",
                              real_sector_ops=len(device["sector_operations"]),
                              stock_cdfs_copy_windows=len(source["stock_cdfs_copy_windows"]),
                              observed_mode_sense_medium_type=device["observed_medium_type_01"])
            else:
                require(source["graph_sha256"] == MP0 and source["fea_sha256"] == FEA,
                        "Atlas used wrong authored revision")
                actual["scope"] = "held H26 exact FEA → stock bulk projection/dispatch → component pixels"
            result[lane] = actual
        gfx, measured = self.run("010","atlas-storage/gfx_runtime_boundary_010.py",
                                 (self.repos["009"],p["decoded"],p["modules"]),work,GFX_PROOF)
        require(all(gfx[key] is False for key in ("live_context","live_com","native_surface","actual_atlas_frame"))
                and gfx["gate_promotions"] == [],"GFX boundary was not held")
        result["gfx-initialization-boundary"] = dict(measured,
            scope="stock TLS / factory / DDRW prefixes, no live graphics object",
            ddrw_methods=gfx["ddstub_process_attach"]["methods"],
            ddrw_registered=gfx["ddstub_process_attach"]["registerapiset_executed"])
        return result

    def core_and_navigation(self, work, pair):
        p = self.paths
        r = self.repos["009"]
        core, vm = self.run("010","system-core/qemu_core_010.py",
            (r,p["decoded"],p["qemu"],p["qemu_data"]),work,CORE_PROOF)
        require(all(core[k] is False for k in ("kernel_session_cold_oem","w32a_registered","actual_opened_file"))
                and core["gates_passed"] == [],"kernel observation escaped component scope")
        new = core["new_guest_evidence"]
        progress = new["actual_scheduler_dispatch"]
        getter = new["genuine_lock_and_tid_consumer"]
        require(getter["consumer_executed_guest_read_through_mmu"] is True
                and progress["after_store"]["r0"] == getter["native_tid_read_after"]["r6"],
                "scheduler producer and consumer not connected")
        nav, controls = self.run("010","navigation/native_navigation_010.py",(
            "--repo",r,"--decoded",p["decoded"],"--modules",p["modules"],"--original",p["benelux"],
            "--author-baseline",pair/"GEO-BASIS.NON_DRIVABLE.mp0lab",
            "--author-s10",work/"s10-geometry-only.NON_DRIVABLE"/"MAP-S10.NON_DRIVABLE.mp0lab",
        ),work,NAV_PROOF)
        addr = nav["original_address_chain"]
        turns = nav["original_turn_filter"]
        held = nav["author_turn_hold"]
        require(nav["observed_actual_route"] is False and nav["actual_live_transport_and_colocation"] is False
                and addr["source_original_iso_sha256"] == turns["input_original_BeNeLux_iso_sha256"]
                == self.inputs["benelux"]["sha256"] and held["H26_MF005_MP0_sha256"] == MP0
                and held["new_010_S10_MP0_sha256"] == GRAPH_PRODUCT,
                "navigation control scope or input revision differs")
        return {
            "kernel-component": dict(vm, scope="detached NK allocator/scheduler→TID consumer (not CE process runtime)",
                native_tid_producer_and_consumer_matched=True,
                first_kernel_api_exception=new["first_kernel_api_exception"]["exception_code"]),
            "navigation-components": dict(controls,
                scope="original stock address and junction components; exact H26/S10 negative activity held",
                original_positive_component_chains=len(addr["original_positive_full_chains"]),
                anchor_checks=turns["native_component_counts"]["native_anchor_executions"],
                arm_pairs_checked=turns["native_component_counts"]["all_anchor_arm_pairs_with_self"],
                author_mp0_pair=[MP0,GRAPH_PRODUCT]),
        }

    def data_components(self, work, capsule, pair):
        results = {
            "h26-pdx-source-deck": self.project_h26(work,capsule),
            "original-iof-il-pack": self.rebuild_original_intersections(work),
        }
        graph_args = self.graph_args(work,pair)
        native, measured = self.run("010","mp0-s10/s10_readback_010.py",
                                    (*graph_args,"--native","--native-cohort","size"),work,GRAPH_NATIVE)
        n = native["native_component_replay"]
        require(native["mp0_sha256"] == GRAPH_PRODUCT and n["native_provider_used"] is False
                and n["normalized_from_actual_new_container"] is True,"native S10 component scope drift")
        results["s10-stock-positions"] = dict(measured, scope="stock XY on actual new container, not a live provider",
            geometry_cases=n["s10_geometry_cases"], xy_cases=n["native_xy_cases"], mp0_sha256=GRAPH_PRODUCT)
        costs, observed = self.run("010","mp0-s10-cost/s10_cost_boundary_010.py",
                                  graph_args,work,COST_PROOF)
        require(costs["mp0_sha256"] == GRAPH_PRODUCT and costs["numbers_are_edge_projections_not_route"] is True
                and costs["no_routing_or_access_admitted"] is True,"S10 cost scope drift")
        results["s10-cost-differential"] = dict(observed, scope="local rounded edge cost, not a route",
            same_length_does_not_imply_same_cost=True,
            checked_local_cost_modes=costs["all_curve_cost_delta_census"])
        if "historic_turns" in self.paths:
            turn_dir = work/"reissued-structural-turns.NON_DRIVABLE"
            turns, measure = self.run("010","mp0-s10/s10_reissue_turns_010.py",
                (*graph_args,"--historic-turns",self.paths["historic_turns"],"--turn-output",turn_dir),
                work,TURN_PROOF)
            require(turns["mp0_sha256"] == GRAPH_PRODUCT and turns["native_rule_encoding_emitted"] is False
                    and turns["live_native_transition_or_route_tested_here"] is False,
                    "structural turn reissue promoted or attached to wrong binary")
            actual = verified(turn_dir/"TURNS-S4-S5.NON_DRIVABLE.private.jsonl",
                              turns["private_witness_sha256"],274753)[0]
            verified(turn_dir/"TURN-REBIND-010.json",TURN_PROOF)
            results["s10-structural-turns"] = dict(measure, scope="reissued S4/S5 structural witnesses, no permissions",
                mp0_sha256=GRAPH_PRODUCT, statistics=turns["statistics"], actual_s4_s5_witness=actual)
        return results

    def campaign(self, work, capsule, pair):
        results = self.compiler(work,pair)
        # Each worker consumes immutable shared inputs and writes disjoint private outputs.
        # Merely running concurrently is not a shared guest/OS session.
        with ThreadPoolExecutor(max_workers=3) as workers:
            jobs = (
                workers.submit(self.data_components,work,capsule,pair),
                workers.submit(self.atlas_lanes,work,pair),
                workers.submit(self.core_and_navigation,work,pair),
            )
            for finished in jobs:
                other = finished.result()
                require(not set(results) & set(other), "duplicate replay observation role")
                results.update(other)
        return results

    def execute(self, stage):
        stage.mkdir(mode=0o700)
        private = stage/"private.NON_DRIVABLE"
        private.mkdir(mode=0o700)
        h26,pair,pair_stdout = self.materialize(private)
        if self.a.profile == "baseline":
            evidence = self.baseline(private,pair)
        elif self.a.profile == "compiler":
            evidence = self.compiler(private,pair)
        else:
            evidence = self.campaign(private,h26,pair)
        # Do not issue an observation if a component touched originals or drifted its source.
        require(self.inputs == self.check_inputs(), "source changed during the replay")
        self.check_current_code()
        exact_revisions(self.repos)
        h26_data = exact_capsule(h26)
        self.check_pair(pair)
        matrix = verified(h26/MATRIX,ACCEPTANCE_PIN)[1]
        gates = parse(matrix)
        require(len(gates["gates"]) == 31 and len(gates["historical_crosswalk"]) == 17 and
                gates["passed_scoped"] == ["B01","D05"] and gates["full_release_gates_confirmed"] == 0,
                "acceptance scope drift")
        write_new(stage/MATRIX,matrix)
        write_new(stage/MARKER,b"BLOCKER 001 / NO_GO\nOffline evidence only. Never burn, install, or route.\n")
        proof = {
            "schema": SCHEMA, "base_commit": REVS["009"], "release": NO_GO,
            "profile": self.a.profile, "input_mode": "exact-local-copy" if self.staged_source else "clean-build",
            "live_same_guest_session": False, "media_or_iso_created": False, "physical_observation": False,
            "native_route_or_acceptance_claimed": False, "gates_promoted": [],
            "frozen_matrix_sha256": ACCEPTANCE_PIN, "grouped_gates": 31, "historical_gates": 17,
            "h26_capsule_sha256": H26_MANIFEST, "h26_mp0_sha256": MP0, "h26_fea_sha256": FEA,
            "h26_atlas_handoff_actual_stdout_sha256": pair_stdout,
            "h26_roles": h26_data["roles"],
            "source_inputs": self.inputs, "observations": evidence,
            "private_inventory": inventory(private),
        }
        write_new(stage/REPORT,stable_json(proof))
        return proof


def verify_result(old, new):
    a = inventory(old)
    b = inventory(new)
    require(a == b, "independent replay produced different paths or bytes")
    for name in a["files"]:
        with (old/name).open("rb") as f, (new/name).open("rb") as g:
            for block in iter(lambda:f.read(1024**2), b""):
                require(block == g.read(1024**2), "byte comparison failed: " + name)
            require(not g.read(1), "unexpected comparison suffix")
    return len(a["files"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run","verify","release-guard"))
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--profile", choices=("baseline","compiler","campaign"), default="compiler")
    for rev in REVS:
        parser.add_argument("--repo-"+rev,type=Path)
    for name in ("h26-zip","mf002-zip","benelux","decoded","modules","capsule","qemu","qemu-data","historic-turns"):
        parser.add_argument("--"+name,type=Path)
    a = parser.parse_args(argv)
    try:
        target = plain(a.output)
        if a.action == "release-guard":
            print(stable_json({"release": NO_GO, "installable": False, "media_created": False}).decode(),end="")
            return 3
        need_paths = ("repo_007","repo_008","repo_009","h26_zip","mf002_zip","benelux","decoded","modules")
        require(all(getattr(a,name) is not None for name in need_paths), "need three pinned source trees and all read-only inputs")
        if a.action == "run":
            absent_output(target)
        else:
            require(target.name.endswith(".NON_DRIVABLE") and target.is_dir(), "verify needs an existing held output")
        replay = Replay(a)
        with tempfile.TemporaryDirectory(prefix=".omega010-", dir=target.parent) as tmp:
            stage = Path(tmp)/"proof.NON_DRIVABLE"
            proof = replay.execute(stage)
            if a.action == "run":
                atomic_publish(stage,target)
            else:
                count = verify_result(target,stage)
                proof = {"schema": SCHEMA, "release": NO_GO, "profile": a.profile,
                         "independent_replay": True,"identical_files": count,
                         "receipt_sha256": digest(stable_json(proof)),
                         "gates_promoted": [],"native_route_or_acceptance_claimed":False}
        print(stable_json(proof).decode(),end="")
        return 0
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as e:
        print("OMEGA 010 HOLD: " + str(e),file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
