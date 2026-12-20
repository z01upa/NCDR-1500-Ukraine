"""Compare a private, ordinary application's two ROM reads to exact offline bytes.

This is the byte transport's consumer. A valid observation is still an
application claim. Neither it nor the PE audit authenticates an OEM session.
"""
from __future__ import annotations

from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
from types import ModuleType

BASE = "4789125977a83f0e11e2693dffc0403a06fe910f"
ROOT = Path("research/omega-native-open-blocker-001")
BYTES_ROM, BYTES_FRAME = 6663, 4548
HEAD = struct.Struct("<4I")
SIZE = HEAD.size + BYTES_FRAME + 2 * BYTES_ROM + 2
MAGIC = 0x31324650
FILES = {
    "lifecycle": ("019/provider/provider_evidence_019.py",
                  "52bde56b6c83594836d39897bfaa24d5d11370af285de4fd8559a3ef4d0801da"),
    "pe": ("018/provider/provider_binary_018.py",
           "ba841b54ad4c33f18b5c6f56acf25bd641df84ee5d5be08e0f5fee07cf882576"),
    "source": ("017/provider/PROVIDER-SOURCE-PLAN-017.json",
               "547528c95e64c20dfa476c67885ebeb052ff5c127974854b9d1712dbf58a18e3"),
    "exports": ("017/provider/PROVIDER-ORDINARY-APIS-017.json",
                "d09542606f7d5743cc0e2a60598685262270d68acb7e2e4df4adb2374ab81763"),
    "transport": ("006/ROM-REFERENCE.json",
                  "c986cfd437d6254257a47baff290e4e8d1282e56c4a7f2c181d6dd965776b57f"),
}


def need(cond, reason):
    if not cond:
        raise ValueError(reason)


def sha(b):
    return sha256(b).hexdigest()


def bounded(path, cap):
    need(path.is_file() and not path.is_symlink(), "regular local input required")
    with path.open("rb") as f:
        data = f.read(cap + 1)
    need(len(data) <= cap, "input exceeded the expected bound")
    return data


def pinned(base, key):
    path, expected = FILES[key]
    raw = bounded(base / ROOT / ("omega_absolute_" + path), 131072)
    need(sha(raw) == expected, "frozen evidence dependency differs: " + key)
    return raw


def fixed_base(base):
    actual = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(base), "rev-parse", "HEAD"],
        text=True, timeout=15,
    ).strip()
    need(actual == BASE, "exact OMEGA 020 checkout required")


def frozen_component(base, key):
    raw = pinned(base, key)
    name = "_omega021_frozen_" + key
    module = ModuleType(name)
    sys.modules[name] = module
    exec(compile(raw, FILES[key][0], "exec", dont_inherit=True), module.__dict__)
    return module


def reference_from_packet(packet, transport, plan):
    rom = plan["rom"]
    need(rom["bytes"] == transport["logical_file_bytes"] == BYTES_ROM
         and rom["transport_bytes"] == transport["transport_packet_bytes"] == BYTES_ROM + 1
         and rom["packet_padding_excluded"] == transport["packet_padding_excluded"] == 1
         and rom["sha256"] == transport["full_file_sha256"]
         and len(packet) == BYTES_ROM + 1
         and sha(packet) == transport["inputs_sha256"]["transport_packet_415"],
         "supplied offline transport packet differs from the frozen packet oracle")
    raw = packet[:BYTES_ROM]
    need(sha(raw) == rom["sha256"], "transport content disagrees with the logical ROM-file bytes")
    return raw


def compare_observation(raw, reference, plan, nonce, candidate_sha256, reconcile):
    need(len(raw) == SIZE, "wrong O21 observation length")
    need(HEAD.unpack_from(raw) == (MAGIC, SIZE, 2, 0) and raw[-2:] == b"\0\0",
         "not a complete two-generation observation")
    lifecycle = raw[HEAD.size:HEAD.size + BYTES_FRAME]
    existing = reconcile(lifecycle, plan, nonce, False, candidate_sha256)
    need(existing["app_report_matches_pinned_reference"], "application lifecycle failed")
    rom = plan["rom"]
    need(rom["bytes"] == BYTES_ROM and len(reference) == BYTES_ROM
         and sha(reference) == rom["sha256"]
         and sha(reference[:64]) == rom["probe_windows"][0]["sha256"],
         "supplied offline reference is not the complete pinned ROM-file content")
    start = HEAD.size + BYTES_FRAME
    generations = [raw[start + i * BYTES_ROM:start + (i + 1) * BYTES_ROM] for i in range(2)]
    need(generations[0] == reference and generations[1] == reference,
         "privately captured payload differs from the pinned ROM bytes")
    return {
        "schema": "omega021.private-byte-observation.v1",
        "scope": "application byte observation only; does not authenticate source or session",
        "independent_byte_comparison": True,
        "independent_sha256": [sha(b) for b in generations],
        "bytes_compared_per_generation": BYTES_ROM,
        "capture_sha256": sha(raw),
        "reference_sha256": sha(reference),
        "application_lifecycle": existing,
        "sdk_provenance_verified": False,
        "genuine_oem_session_verified": False,
        "w32a_verified": False,
        "cdfs_verified": False,
        "data_manager_verified": False,
        "new_gates_promoted": [],
        "release": "BLOCKER 001 / NO_GO",
    }


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("--base", type=Path, required=True)
    p.add_argument("--candidate", type=Path, required=True)
    p.add_argument("--private-observation", type=Path, required=True)
    ref = p.add_mutually_exclusive_group(required=True)
    ref.add_argument("--private-reference", type=Path)
    ref.add_argument("--private-transport-packet", type=Path,
                     help="prior authorized offline extraction; identical pin, 1 pad byte excluded")
    p.add_argument("--nonce", required=True)
    a = p.parse_args()
    try:
        fixed_base(a.base)
        p19 = frozen_component(a.base, "lifecycle")
        pe = frozen_component(a.base, "pe")
        plan = json.loads(pinned(a.base, "source"))
        exports = json.loads(pinned(a.base, "exports"))["exports"]
        candidate = bounded(a.candidate, 8 * 1024 * 1024)
        audited = pe.classify(candidate, exports)
        need(audited.get("passes_static_probe_contract") is True
             and audited["minimum_subsystem_version"] == [2, 12],
             "candidate lacks the exact 2.12 recipe's static PE and import contract")
        if a.private_transport_packet:
            transport = json.loads(pinned(a.base, "transport"))
            reference = reference_from_packet(
                bounded(a.private_transport_packet, BYTES_ROM+1), transport, plan,
            )
        else:
            reference = bounded(a.private_reference, BYTES_ROM)
        result = compare_observation(
            bounded(a.private_observation, SIZE), reference, plan, a.nonce, sha(candidate), p19.reconcile,
        )
    except (OSError, ValueError, KeyError, TypeError, struct.error, subprocess.SubprocessError) as ex:
        p.exit(2, "Private byte observation held: " + str(ex) + "\n")
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
