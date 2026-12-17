"""Read-only manifest gate for detached outputs. No stage or activation command."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from preflight9 import NAMES, TYPES, pinned_json, review
from total_transaction import verify as recompile_verify

RECEIPT = "CITY-TRANSACTION.json"
BASELINE_SHA256 = "21acf686631f7f1a94b332c74da813625069d4779eacfb085b0770f194f86819"
DISABLED_NAME = "ZONE.CFG.disabled"
DISABLED_BYTES = b"khk = DB 0"
PROPOSAL_NAMES = {
    kind: f"Future.NON_DRIVABLE.{kind.lower()}logical"
    for kind in sorted(TYPES)
}
PROPOSAL_MANIFEST = "ADDRESS-REVIEW.json"
REBUILD_INPUTS = ("source", "boundary", "mp0", "graph_receipt", "index")


def regular(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"not an independent regular file: {path.name}")
    return path.read_bytes()


def exact_folder(folder, files):
    if (folder.is_symlink() or not folder.is_dir()
            or set(p.name for p in folder.iterdir()) != set(files)):
        raise ValueError("unexpected folder inventory; no extra or active files")


def disabled_review(marker):
    if marker is None:
        return "NOT_STAGED"
    if marker.name != DISABLED_NAME or regular(marker) != DISABLED_BYTES:
        raise ValueError("only the exact detached disabled marker may be reviewed")
    return "DETACHED_DISABLED_MARKER_ONLY"


def inspect(baseline, pin, *, disabled=None, rebuild_inputs=None,
            proposal=None, proposal_pin=None):
    """Return scoped findings. No output file is created by this interface."""
    if pin != BASELINE_SHA256:
        raise ValueError("unknown verified baseline pin")
    exact_folder(baseline, set(NAMES.values()) | {RECEIPT})
    manifest = regular(baseline / RECEIPT)
    base = pinned_json(manifest, pin)
    if (base.get("active_configuration") is not False
            or base.get("same_revision_for_admitted_components_only") is not True
            or base.get("city_complete") is not False
            or base.get("address_ready") is not False
            or base.get("primary_graph_rebuilt") is not True):
        raise ValueError("baseline cannot claim approval, completeness or activation")
    staged = {k:regular(baseline/name) for k,name in NAMES.items()}
    state = review(staged,manifest,pin)
    disabled_state = disabled_review(disabled)
    if (proposal is None) != (proposal_pin is None):
        raise ValueError("future proposal requires a separate independent pin")
    if proposal is not None:
        exact_folder(proposal, set(PROPOSAL_NAMES.values()) | {PROPOSAL_MANIFEST})
        state = review(staged,manifest,pin,
                       proposed={k:regular(proposal/name) for k,name in PROPOSAL_NAMES.items()},
                       joint_manifest=regular(proposal/PROPOSAL_MANIFEST),joint_pin=proposal_pin)
    replayed = False
    if rebuild_inputs is not None:
        if type(rebuild_inputs) is not dict or set(rebuild_inputs) != set(REBUILD_INPUTS):
            raise ValueError("all five exact primary input paths required for two-run replay")
        rebuilt = recompile_verify(*(rebuild_inputs[k] for k in REBUILD_INPUTS),baseline)
        if rebuilt != base:
            raise ValueError("recompiled transaction receipt differs from reviewed receipt")
        replayed = True
    # Check the pinned bytes again after reading a separately stored proposal or rebuilding.
    exact_folder(baseline, set(NAMES.values()) | {RECEIPT})
    if manifest != regular(baseline/RECEIPT) or any(staged[k]!=regular(baseline/name)
                                                  for k,name in NAMES.items()):
        raise ValueError("baseline changed during readiness review")
    joint = state["structural_candidate"]
    return dict(schema="read-only-factory-readiness-v1",release="NO_GO",
                active_configuration=False,native_accepted=False,resources_preserved=9,
                two_clean_rebuilds_replayed=replayed,baseline=state,
                disabled_zone_review=disabled_state,write_or_activation_permitted=False,
                blockers=dict(
                    S8="PENDING_NATIVE_HOUSE_SELECTION" if joint else "NO_VERIFIED_ADDRESS_ROWS",
                    IOF_IL="PENDING_NATIVE_MENU_BEHAVIOR" if joint else "NO_REVIEWED_SAME_REVISION_PLAN",
                    ZONE_CFG="NO_CONFIRMED_NATIVE_ACCEPTANCE_OR_OWNER_AUTHORIZATION",
                ))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("baseline",type=Path)
    cli.add_argument("baseline_sha256")
    cli.add_argument("--disabled",type=Path)
    cli.add_argument("--rebuild",nargs=5,type=Path,metavar=REBUILD_INPUTS)
    cli.add_argument("--proposal",type=Path)
    cli.add_argument("--proposal-sha256")
    a = cli.parse_args()
    print(json.dumps(inspect(a.baseline,a.baseline_sha256,disabled=a.disabled,
                             rebuild_inputs=(dict(zip(REBUILD_INPUTS,a.rebuild,strict=True))
                                             if a.rebuild else None),
                             proposal=a.proposal,proposal_pin=a.proposal_sha256),
                     indent=2,sort_keys=True))
