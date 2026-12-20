"""Cross-read only ordinary COREDLL PE export metadata of the exact ROM."""

from argparse import ArgumentParser
from pathlib import Path
import runpy

from provider_sources_017 import BASE, TREE, dump, need, sha

EXPORT_API_SHA = "0d253f22a30adfb3e86393b09458414ea60d6dfd06578bf8cfd288da1d6ee214"
IDENTITY_NAMES = ("GetCurrentProcessId", "GetCurrentThreadId")


def inventory(repo, decoded, modules):
    old = repo / TREE / "omega_absolute_007/native-rom/rom_probe_exports.py"
    need(sha(old.read_bytes()) == EXPORT_API_SHA, "unexpected frozen export receipt routine")
    # Re-use the same two independently implemented export readers for both
    # presence and absent-name controls. Neither executes stock instructions.
    from sys import path
    path.insert(0, str(old.parent))
    try:
        o7 = runpy.run_path(str(old))
    finally:
        path.pop(0)
    obs = o7["observe"](repo, decoded, modules)
    readers = []
    for rel, digest in o7["SOURCES"].items():
        item = repo / rel
        need(sha(item.read_bytes()) == digest, "unexpected immutable PE reader")
        readers.append(runpy.run_path(str(item)))
    a, b, disk = readers
    primary, provenance = a["modules_for"](decoded, modules)
    old_binary = disk["Image"](decoded)
    edition = next(x for x in old_binary.meta["rom_candidates"] if x["nummods"] == 154)
    co = primary["coredll.dll"]
    independent = b["Module"](old_binary, edition, "coredll.dll", disk["ce_blocks"]).exports()

    present = {}
    for name in (*o7["ORDINALS"], *IDENTITY_NAMES):
        ordinal = co.symbols.get(name)
        known = independent.get(name)
        need((ordinal is None and known is None) or
             (ordinal is not None and known is not None and known == (ordinal, co.exports[ordinal]["link_va"])),
             "independent readers disagree on named export")
        present[name] = {"named_export_present": ordinal is not None, "ordinal": ordinal}
    need(all(present[n]["named_export_present"] for n in o7["ORDINALS"])
         and not any(present[n]["named_export_present"] for n in IDENTITY_NAMES),
         "PT/IT ordinary named-export visibility differs from the expected exact original")
    return {"schema": "omega017.provider-ordinary-export-inventory.v1", "base": BASE,
            "scope": "static public COREDLL names only; no runtime ID observation", "exports": present,
            "image_sha256": obs["addressed_image_sha256"],
            "restoration_manifest_sha256": provenance["restored_sections_manifest_sha256"],
            "legacy_export_check_sha256": EXPORT_API_SHA, "independent_readers": 2,
            "default_probe_does_not_import_identity_names": True,
            "matching_sdk_could_supply_another_documented_definition": "unverified",
            "application_built_or_loaded_for_this_ce": False, "live_system_executed": False,
            "release": "BLOCKER 001 / NO_GO", "new_gates_promoted": []}


def main():
    p = ArgumentParser(description=__doc__)
    for name in ("repo-016", "decoded", "modules"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    try:
        out = inventory(a.repo_016, a.decoded, a.modules)
    except (OSError, ValueError, KeyError, ImportError, StopIteration) as e:
        p.exit(2, f"OMEGA 017 ordinary export check held: {e}\n")
    print(dump(out), end="")


if __name__ == "__main__":
    main()
