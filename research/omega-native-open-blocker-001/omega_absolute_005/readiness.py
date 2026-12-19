"""Validate artifact links and show which OMEGA 005 acceptance evidence is missing.

This report never installs, creates an ISO, or independently attests a claimed
native session. A complete row is only a packet for an independent reviewer.
"""
from pathlib import Path
import argparse
import hashlib
import json
import re

BASE = "a3089824ad20ced023a7b29e815beea52d4ed284"
RULES = (
    ("verified_baseline", "reproducible_regression"),
    ("original_live_open", "original_live_readback"),
    ("author_live_mp0", "author_live_fea"),
    ("author_live_registration",),
    ("author_atlas_kharkiv_frame", "author_atlas_pisochyn_frame"),
    ("author_live_city_search", "author_live_street_search", "author_live_house_search"),
    ("author_live_destination_binding",),
    ("author_live_urban_route",),
    ("author_live_manoeuvres", "author_live_voice"),
    ("author_live_intercity_route",),
    ("mastered_installable_iso",),
    ("independent_physical_trial",),
    ("universal_clean_builds", "independent_multi_region_validation"),
)
SCOPE = dict((kind, "live") for i in range(1, 10) for kind in RULES[i])
SCOPE.update({kind: "offline" for i in (0, 10, 12) for kind in RULES[i]})
SCOPE["independent_physical_trial"] = "physical"
GROUPS = ((1,), (2, 3, 4), (5, 6, 7, 8), (9,), (11,))
SHA = re.compile(r"[0-9a-f]{64}\Z")


def unique_object(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate JSON key")
        out[k] = v
    return out


def sha_file(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def evaluate(card, folder):
    if not isinstance(card, dict) or set(card) != {"base", "supporting", "witnesses"} or card["base"] != BASE:
        raise ValueError("invalid pinned campaign packet")
    if any(not isinstance(card[k], list) for k in ("supporting", "witnesses")):
        raise ValueError("expected evidence arrays")
    folder = folder.resolve()
    seen = {}
    refs = {}
    for field in ("supporting", "witnesses"):
        for r in card[field]:
            if not isinstance(r, dict) or not isinstance(r.get("kind"), str) or not r["kind"]:
                raise ValueError("missing evidence kind")
            if set(r) != {"kind", "scope", "artifact", "sha256", "session"} or r["kind"] in seen:
                raise ValueError("unknown fields or duplicated evidence kind")
            scope, kind = r["scope"], r["kind"]
            if field == "supporting" and (kind in SCOPE or scope not in {"offline", "isolated_stock"}):
                raise ValueError("supporting observation cannot assert acceptance")
            if field == "witnesses" and (kind not in SCOPE or scope != SCOPE[kind]):
                raise ValueError("evidence scope does not satisfy named witness")
            if scope in {"live", "physical"}:
                if not isinstance(r["session"], str) or not r["session"].strip():
                    raise ValueError("native or physical evidence requires a session")
            elif r["session"] is not None:
                raise ValueError("offline evidence cannot carry a live session")
            if not isinstance(r["artifact"], str) or not isinstance(r["sha256"], str) or not SHA.fullmatch(r["sha256"]):
                raise ValueError("artifact path or digest invalid")
            rel = Path(r["artifact"])
            f = (folder / rel).resolve()
            if rel.is_absolute() or ".." in rel.parts or not f.is_relative_to(folder) or not f.is_file():
                raise ValueError("evidence file missing or escapes scope")
            if f not in refs:
                refs[f] = sha_file(f)
            if refs[f] != r["sha256"]:
                raise ValueError("artifact SHA-256 mismatch")
            seen[kind] = r
    mixed = set()
    for group in GROUPS:
        members = [seen[k] for i in group for k in RULES[i] if k in seen]
        if len({r["session"] for r in members}) > 1:
            mixed.update(group)
    stages = []
    chain = True
    for i, kinds in enumerate(RULES):
        missing = [k for k in kinds if k not in seen]
        scope_ok = not missing and i not in mixed
        state = "pending_evidence" if missing else "mixed_sessions" if i in mixed else (
            "requires_independent_review" if chain else "prior_gate_incomplete")
        stages.append({"gate": i, "status": state, "missing": missing})
        chain = chain and scope_ok
    return {"base": BASE, "release": "NO_GO", "gates": stages,
            "artifact_hashes_checked": len(refs), "supporting_observations": sorted(
                k for k in seen if k not in SCOPE),
            "note": "Verified file identity only; independent native/physical review still required."}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("packet", type=Path)
    a = p.parse_args()
    obj = json.loads(a.packet.read_text(), object_pairs_hook=unique_object)
    print(json.dumps(evaluate(obj, a.packet.parent), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
