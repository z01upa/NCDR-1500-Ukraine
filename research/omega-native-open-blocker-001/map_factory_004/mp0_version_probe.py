"""Build only a detached 94-byte MP0 header probe. Never build map media."""
from __future__ import annotations

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
import json
import re

BASE = "6c00268ea6423cbab9f8a1bbf7aee814f4fbdb47"
STAGES = Path("research/omega-native-open-blocker-001")
SOURCE = STAGES / "map_factory_002/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab"
SOURCE_SHA = "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
SOURCE_EXTENT = 1577462
REGIONAL = STAGES / "genesis_001/REGIONAL-METADATA.json"
REGIONAL_SHA = "08c1ff9a5cebb3b9091882b1fd16e81712954183eca259703ab352753780bcf3"
H19 = STAGES / "h19_contract/H19-EVIDENCE.json"
H19_SHA = "833702e057fd10204ebc5b4257fdfdf1f58b162574b7b88e88e618bb2b4bac2e"
IDS = tuple(map(str, (7178, 7182, 7183, 7184, 7185, 7186, 7187, 7188)))
SIZE = 94
VERSION = slice(64, 80)
PROBE_ENDING = ".mp0-header-probe"


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(blob):
    return sha256(blob).hexdigest()


def read_exact(path, expected, limit):
    """A bounded read also rejects extra bytes, rather than hashing a prefix."""
    with path.open("rb") as handle:
        raw = handle.read(limit + 1)
    need(len(raw) <= limit and sha(raw) == expected, f"pin mismatch: {path.name}")
    return raw


def derive_lab_slot(h19, regional):
    """Derive an observed resource-class test value, never a production suffix."""
    family = h19["version"]["family"]
    need(re.fullmatch(r"[0-9]+\.[0-9]+\.", family) is not None,
         "expected unmodified parsed compatibility family")
    rows = regional["originals"]
    corpus = h19["corpus"]
    need(tuple(o["id"] for o in rows) == IDS and tuple(o["id"] for o in corpus) == IDS,
         "need exactly eight independent read-only originals")
    names = []
    for raw, typed in zip(corpus, rows, strict=True):
        need(raw["iso_sha256"] == typed["iso_sha256"], "corpus cross-pin mismatch")
        slot = bytes.fromhex(raw["version64"])
        need(len(slot) == 16 and b"\x00" in slot, "unbounded MP0 slot")
        version_text, padding = slot.split(b"\x00", 1)
        need(not any(padding), "nonzero padding is not the observed MP0 grammar")
        version = version_text.decode("ascii")
        projections = typed["resource_projections"]
        need(typed["rgb"]["mp0_format64"] == version
             and projections["MP0"]["format64_projected"] == version,
             "raw/typed MP0 disagrees")
        need(version.startswith(family) and re.fullmatch(r"[0-9]+", version[len(family):]),
             "wrong observed numeric corpus suffix")
        need(projections["CL"]["format64_projected"] != version
             and projections["CL"]["format64_projected"].startswith(family),
             "resource-type discriminator changed")
        names.append(version)
    need(len(set(names)) == 1, "no stable resource-class observation")
    return family, names[0]


def build(repo: Path):
    original = read_exact(repo / SOURCE, SOURCE_SHA, SOURCE_EXTENT)
    need(len(original) == SOURCE_EXTENT and b"NO_GO\x00" in original[:32],
         "wrong disabled MF002 source")
    h19 = json.loads(read_exact(repo / H19, H19_SHA, 1 << 20))
    regional = json.loads(read_exact(repo / REGIONAL, REGIONAL_SHA, 1 << 20))
    family, label = derive_lab_slot(h19, regional)
    base = original[:SIZE]
    need(base[SIZE-4:SIZE] == bytes(4) and not any(base[32:80]),
         "version/edition laboratory blanks differ")
    encoded = label.encode("ascii") + b"\x00"
    need(len(encoded) <= 16, "observed version doesn't fit slot")
    slot = encoded.ljust(16, b"\x00")
    fragment = base[:VERSION.start] + slot + base[VERSION.stop:]
    changed = [i for i, (before, after) in enumerate(zip(base, fragment, strict=True))
               if before != after]
    need(len(fragment) == SIZE and changed
         and all(VERSION.start <= i < VERSION.stop for i in changed),
         "detached fragment crossed its declared scope")
    receipt = {
        "artifact": "detached-header-probe-only",
        "base_commit": BASE,
        "candidate_visible_edition_written": False,
        "catalogue_or_s5_written": False,
        "format_family_observed": family,
        "format_revision_policy_for_authored_media_established": False,
        "full_mp0_written": False,
        "independent_evidence": {"h19_sha256": H19_SHA, "regional_sha256": REGIONAL_SHA,
                                 "originals": list(IDS)},
        "live_media_read": False,
        "native_runtime_tested_by_this_writer": False,
        "output": {"bytes": len(fragment), "sha256": sha(fragment),
                   "changed_offsets": changed, "field_offset": VERSION.start,
                   "field_extent": VERSION.stop - VERSION.start},
        "probe_value_seen_in_corpus_by_resource_type": label,
        "release": "NO_GO",
        "schema": "mf004-detached-mp0-version-probe-v1",
        "source": {"bytes": len(original), "sha256": sha(original),
                   "header94_sha256": sha(base),
                   "unchanged_graph_remainder_sha256": sha(original[SIZE:])},
    }
    return fragment, receipt


def write_probe(path: Path, probe: bytes):
    need(path.name.endswith(PROBE_ENDING) and not path.name.startswith("."),
         f"output must visibly end in {PROBE_ENDING}")
    need(len(probe) == SIZE, "only a detached 94-byte fragment is permitted")
    # No overwrite, no symlink target, never use a device name or main map path.
    with path.open("xb") as handle:
        need(handle.write(probe) == len(probe), "short detached probe write")


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--output", type=Path, help="new *.mp0-header-probe (otherwise receipt only)")
    a = p.parse_args()
    fragment, receipt = build(a.repo)
    if a.output is not None:
        write_probe(a.output, fragment)
    print(json.dumps(receipt, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
