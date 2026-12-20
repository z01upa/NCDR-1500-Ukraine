#!/usr/bin/env python3
"""Evidence-scoped OEM dependencies for a read-only compatibility audit."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess

BASE = "ee85fdb6b2f02438f717166de725df54c5fe9ee6"
AREA = Path("research/omega-native-open-blocker-001")
RELEASE = "BLOCKER 001 / NO_GO"

HISTORY = {
    "reset": "genesis_003/reset.stock.json",
    "bus": "genesis_003/bus_contract.json",
    "optical": "genesis_003/board_dependencies.json",
    "r2d": "genesis_003/r2d_board_map.json",
    "filesys": "genesis_002/filesys.lifecycle.json",
    "metadata": "omega_absolute_008/system-storage/STOCK-STORAGE-008.json",
    "pre_thread": "omega_absolute_009/system-storage/STORAGE-CHAIN-009.json",
    "nk": "omega_absolute_010/system-core/QEMU-CORE-010.json",
    "mac_l": "omega_absolute_011/sh4/SH4-CONFORMANCE-011.json",
    "mac_w": "omega_absolute_012/sh4/MACW-BACKPORTS-012.json",
    "fpu": "omega_absolute_013/sh4/FPU-COMPARISON-013.json",
    "rom": "omega_absolute_006/ROM-REFERENCE.json",
    "standard_vfs": "omega_absolute_015/system/LINUX-R2D-FILE-015.json",
    "route_cut": "omega_absolute_015/navigation/NAV-RETAINED-ROUTE-015.json",
    "atlas_cut": "omega_absolute_015/atlas/ATLAS-CONTEXT-015.json",
    "linux_threads": "omega_absolute_016/platform/LINUX-R2D-THREADS-016.json",
    "provider": "omega_absolute_016/provider/PROVIDER-DEPENDENCIES-016.json",
    "integration": "omega_absolute_016/integration/RUNTIME-BOUNDARY-016.json",
}

# The edges are prerequisites for the corresponding recognition proof, not a
# universal boot ordering or a claim that one step alone is sufficient.
NODES = {
    "documented_reset_handoff": ((),
        "no preserved witness of actual reset, existing Area 3 RAM/handoff is not reset",
        ("reset",)),
    "platform_side_effects": (("documented_reset_handoff",),
        "OEM pre-MMU transactions known as code intents, not measured board replies",
        ("reset", "bus", "optical")),
    "same_oem_scheduler_thread": (("platform_side_effects",),
        "010 detached guest did produce a process/thread, dispatch and genuine thread consumer; "
        "cold continuation unverified and exception cause unknown",
        ("metadata", "pre_thread", "nk")),
    "same_oem_filesys_and_w32a": (("same_oem_scheduler_thread",),
        "normal service start and class/slot linkage are bounded historical pieces; no live publishing",
        ("filesys", "provider", "integration")),
    "exact_oem_rom_open_read_close_reopen": (("same_oem_filesys_and_w32a",),
        "offline 64-byte and 6663-byte reference pins; no live file object witness",
        ("rom", "filesys", "provider")),
    "separate_oem_atapi_transport_and_event": (("platform_side_effects",),
        "static OEM taskfile, control, mask and callback match neither the ordinary R2D device "
        "placement nor its measured event code",
        ("optical", "r2d")),
    "same_oem_cdfs_hfsd": (("same_oem_filesys_and_w32a", "separate_oem_atapi_transport_and_event"),
        "a standard ATA interrupt is not device activation, a mounted CDFS volume, or an HFSD handle",
        ("optical", "filesys", "provider")),
    "same_oem_data_manager": (("same_oem_cdfs_hfsd",),
        "native original region and resources not observed opened in one session",
        ("provider", "integration")),
    "same_oem_route_or_atlas": (("same_oem_data_manager", "same_oem_scheduler_thread"),
        "no genuine provider-session/current-thread proof or Atlas surface",
        ("route_cut", "atlas_cut", "provider", "integration")),
}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def git(repo, *args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(repo), *args], timeout=20
    )


def history(repo):
    """Load confirmed historical text from Git objects, not a mutable file."""
    require(git(repo, "rev-parse", "HEAD").decode("ascii").strip() == BASE, "wrong OMEGA 016 base")
    data, report = {}, {}
    for key, path in HISTORY.items():
        raw = git(repo, "show", f"{BASE}:{AREA / path}")
        data[key] = json.loads(raw)
        report[key] = {"path": path, "sha256": sha256(raw).hexdigest()}
    return data, report


def paths(target, nodes):
    """Topological prerequisite list with validation of edges and acyclicity."""
    result, gray, done = [], set(), set()

    def visit(node):
        require(node in nodes, "missing dependency node")
        require(node not in gray, "cycle in compatibility dependency graph")
        if node in done:
            return
        gray.add(node)
        for parent in nodes[node][0]:
            visit(parent)
        gray.remove(node)
        done.add(node)
        result.append(node)

    visit(target)
    return result


def graph(repo):
    d, receipts = history(repo)
    r = d["reset"]
    require(r["reset_bytes_present"] is False and r["actual_handoff_proved"] is False
            and r["candidate_handoff_fetched_from_area"] == 3,
            "historical reset scope is inconsistent")
    bus = d["bus"]
    require(bus["physical_register_replies_observed"] is False and bus["kernel_boot_confirmed"] is False,
            "cannot treat historical bus intent as actual hardware state")
    nk = d["nk"]
    require(nk["kernel_session_cold_oem"] is False and nk["w32a_registered"] is False
            and nk["actual_opened_file"] is False
            and bool(nk["new_guest_evidence"]["actual_scheduler_dispatch"])
            and bool(nk["new_guest_evidence"]["genuine_lock_and_tid_consumer"]),
            "cannot establish the scope of detached historical thread data")
    opt = d["optical"]
    require(opt["irq_delivered"] is False and opt["oem_startup_observed"] is False,
            "OEM optical source is not a measured interrupt response")
    # The aperture values below are static software expectations, not a
    # physical wire protocol or suggestions to emulate unverified registers.
    oc = opt["optical_static"]
    o = {
        "taskfile_physical": hex(int(oc["command_p2"], 16) & 0x1fffffff),
        "control_physical": hex(int(oc["control_p2"], 16) & 0x1fffffff),
        "mask_register_physical": hex(int(oc["mask_p2"], 16) & 0x1fffffff),
        "atapi_software_event_key": hex(int(opt["peripheral_irq_slot_controls"]["atapi"]
                                          ["event_key_in_vector_table"],16)),
        "display_software_event_key": hex(int(opt["peripheral_irq_slot_controls"]["display"]
                                            ["event_key_in_vector_table"],16)),
        "actual_oem_event_delivery_measured": False,
    }
    require(d["rom"]["logical_file_bytes"] == 6663 and d["rom"]["first_range"]["size"] == 64
            and d["rom"]["native_bytes_observed"] is False
            and d["filesys"]["file_handle_obtained"] is False
            and d["integration"]["live_W32A_proven"] is False,
            "cannot promote a host reference to a live descriptor/bytes")
    before_release = paths("same_oem_route_or_atlas", NODES)
    return {
        "sources": receipts,
        "historical_order": [
            {"point": "reset/handoff", "evidence": "undemonstrated input; transported NV image is not reset"},
            {"point": "GENESIS early boundaries", "evidence": "static board register intents and detached prefixes"},
            {"point": "OMEGA008/009", "evidence": "local ROM metadata and boot-state components, no genuine W32A handle"},
            {"point": "OMEGA010", "evidence": "last verified isolated OEM state: real NK scheduler dispatch, "
                                           "thread identity read by unchanged guest consumer"},
            {"point": "OMEGA011–016", "evidence": "arithmetic/FPU/SH4 Linux/POSIX controls are independent; "
                                               "no further continuous OEM boot stage verified"},
        ],
        "nodes": {name: {"prerequisites": list(pred), "status": "open", "observed_scope": obs, "evidence": list(ev)}
                  for name, (pred, obs, ev) in NODES.items()},
        "necessary_for_common_provider": before_release,
        "earliest_undemonstrated_platform_input": "documented_reset_handoff",
        "minimum_legitimate_unlock": {
            "cold_path": "an authorized board-specific BSP/configuration or a read-only independently verified "
                         "reset-to-NK handoff witness for this board revision, with initial memory/BSC and "
                         "actual early peripheral side effects, not guessed replies",
            "runtime_path": "a lawfully accessible already-booting matched OEM CE session with a supported "
                            "read-only observation interface; for W32A acceptance first establish genuine "
                            "normal thread and service identities and full ROM read lifecycle in that same session",
            "optical_path_additional": "matched optical/controller event and aperture evidence in the same "
                                       "OEM revision, then real CDFS/HFSD and Data Manager",
        },
        "reference_scope": {
            "reference_path": d["rom"]["path"],
            "prefix_size": d["rom"]["first_range"]["size"],
            "full_size": d["rom"]["logical_file_bytes"],
            "full_sha256": d["rom"]["full_file_sha256"],
            "live_run": False,
        },
        "oem_optical_software_expectations": o,
        "earlier_detached_stop_cause": "unresolved; static/fresh board mismatch is not an explanation of the 010 exception",
        "live_ce": False,
        "live_w32a": False,
        "live_data_manager": False,
        "acceptance_delta": [],
        "release": RELEASE,
    }
