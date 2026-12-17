"""Bind S8/IOF/IL structural review to the exact staged address profile."""
from hashlib import sha256
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from address_joint.verify import TYPES, verify

PROFILE = frozenset(("MP0", "RD", "CTY", "CT", "CL", "RT", "RL", "ZONE.CFG"))


def gate(staged, reviewed_profile, joint_inputs, review):
    """All profile pins and ordered expected rows need independent provenance.

    This verifies exact structural attachment of the detached joint review. It
    cannot determine how the data was compiled, prove city-wide inclusion, or
    grant startup, search, routing, or native acceptance.
    """
    if set(staged) != PROFILE or set(reviewed_profile) != PROFILE:
        raise ValueError("incomplete staged address profile")
    measured = {name: sha256(blob).hexdigest() for name, blob in staged.items()}
    if measured != reviewed_profile:
        raise ValueError("staged profile differs from independent pins")
    if not isinstance(review, dict) or set(review) != {"pins", "s8", "il"}:
        raise ValueError("unexpected joint review fields")
    if set(joint_inputs) != set(TYPES):
        raise ValueError("incomplete joint address inputs")
    for name in ("MP0", "RD"):
        if joint_inputs[name] != staged[name]:
            raise ValueError("joint " + name + " differs from staged revision")
    checked = verify(joint_inputs, pins=review["pins"],
                     reviewed_s8=map(tuple, review["s8"]),
                     reviewed_il=map(tuple, review["il"]),
                     check_logical_headers=True)
    if not all(checked[k] > 0 for k in ("s8_rows", "explicit_owners", "il_rows")):
        raise ValueError("empty address evidence cannot be integrated")
    return {
        "profile_pins": measured,
        "joint_check": checked,
        "scope": "explicit_review_structural_attachment_only",
        "full_compile_verified": False,
        "city_complete": False,
        "native_accepted": False,
        "release": "NO_GO",
    }
