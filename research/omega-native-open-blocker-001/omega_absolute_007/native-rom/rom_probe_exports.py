"""Cross-check ordinary WinCE probe declarations against public COREDLL exports.

Reuses two frozen read-only PE export parsers. It must not decode instructions,
inspect kernel/protection logic, start a loader or call an export.
"""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import runpy

from rom_probe_observation import BASE, ROM, require

SOURCES = {
    "research/omega-native-open-blocker-001/omega_absolute_005/rom_dependency_inventory.py":
        "f5c767c6535fe25d06a06ef657e2bdc1a4b77c848e665514f1a81eac04d95120",
    "research/omega-native-open-blocker-001/genesis_002/filesys.lifecycle.py":
        "b8843cd0b354fa57417512409454134ddf9bb3668d8d45eff6e3a0cd55b8fe93",
    "research/geometry_breakthrough/module_recovery_v13/recover_modules.py":
        "90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b",
}
ORDINALS = {
    "GetFileAttributesW": 166, "CreateFileW": 168, "ReadFile": 170,
    "GetFileSize": 172, "SetFilePointer": 173, "GetLastError": 516, "CloseHandle": 553,
}
EXTRA = {"GetFileInformationByHandle": 174}


def observe(repo, decoded, modules):
    def pin_script(prop):
        software = repo / prop
        require(sha256(software.read_bytes()).hexdigest() == SOURCES[prop],
                "unmatched frozen reader")
        return runpy.run_path(str(software))

    primary, alternate, image_reader = map(pin_script, SOURCES)
    found, provenance = primary["modules_for"](decoded, modules)
    require(provenance["image_sha256"] == ROM, "wrong addressed image")
    modern = found["coredll.dll"]
    image = image_reader["Image"](decoded)
    edition = next(r for r in image.meta["rom_candidates"] if r["nummods"] == 154)
    prior = alternate["Module"](image, edition, "coredll.dll", image_reader["ce_blocks"])
    legacy = prior.exports()
    observed = {}
    for name, i in (ORDINALS | EXTRA).items():
        ord2 = modern.symbols.get(name)
        require(ord2 == i and modern.exports[i]["executable"] is True,
                "missing executable public COREDLL export")
        require(legacy.get(name) == (i, modern.exports[i]["link_va"]),
                "disagreeing independent public EAT readers")
        observed[name] = {"ordinal": i, "executable_section": True,
                          "in_probe_source": name in ORDINALS}
    return {"schema": "omega-007-coredll-public-probe-exports-v1", "base": BASE,
            "scope": "static_public_export_table_only", "addressed_image_sha256": ROM,
            "restored_section_manifest_sha256": provenance["restored_sections_manifest_sha256"],
            "decoder_sha256": SOURCES, "library": "coredll.dll",
            "exports": observed, "independent_pe_export_readers": 2,
            "target_pe_compiled_or_loaded": False, "native_calls_observed": False,
            "accepted_gate_01": False, "release": "NO_GO"}


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    for name in ("repo", "decoded", "modules"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(observe(a.repo, a.decoded, a.modules), sort_keys=True, indent=2))
