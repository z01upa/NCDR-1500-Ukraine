"""Detached OMEGA 006 dependency matrix. No evidence auto-promotes release."""
import argparse
import json
from pathlib import Path

from capture_check import BASE, assess, load, require

# The user's numbered release sequence is independent of which R&D jobs can run.
GATES = (
    ("rom_w32a_read", "live", ()),
    ("benelux_open", "live", (1,)),
    ("benelux_region", "live", (2,)),
    ("benelux_atlas_pixels", "live", (3,)),
    ("benelux_route", "live", (3,)),
    ("author_mp0_fea_open", "live", (2, 3)),
    ("author_region", "live", (6,)),
    ("kharkiv_pisochyn_atlas_pixels", "live", (4, 7)),
    ("author_full_address", "live", (7,)),
    ("author_native_route", "live", (5, 9)),
    ("author_manoeuvre_voice", "live", (10,)),
    ("author_intercity_route", "live", (10, 11)),
    ("acceptance_disc_image", "release", (8, 12)),
    ("stationary_device_check", "physical", (13,)),
    ("countrywide_repeatable_build", "release", (14,)),
)


def evaluate(capture_reports=()):
    by_stage = {}
    for report in capture_reports:
        require(report["base"] == BASE and report["stage"] in {"rom_file", "benelux_mp0"}
                and report["stage"] not in by_stage
                and report["state"] in {"pending_evidence", "synthetic_control_only", "requires_independent_review"},
                "unknown or duplicated parent capture")
        by_stage[report["stage"]] = report
    gates = []
    for number, (key, scope, depends) in enumerate(GATES, start=1):
        status = "pending_evidence"
        note = None
        if number in (1, 2):
            capture = by_stage.get(("rom_file", "benelux_mp0")[number - 1])
            if capture:
                note = capture["state"]
                # p80 digest alone is always ancillary to the full open witness.
                if number == 1 and note == "requires_independent_review":
                    status = "requires_independent_review"
        upstream = [i for i in depends if gates[i-1]["status"] != "independently_confirmed"]
        gates.append({"gate": number, "name": key, "scope": scope, "status": status,
                      "supporting_capture": note, "unresolved_dependencies": upstream})
    return {"base": BASE, "gates": gates, "release": "NO_GO",
            "confirmed_gates": 0, "iso_created": False,
            "note": "No independent live/physical attestations accepted by this offline tool."}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--capture", type=Path, nargs=2, metavar=("TRACE", "PLAN"), action="append",
                   default=[])
    a = p.parse_args()
    reports = [assess(load(t), t.parent, load(plan), plan.parent) for t, plan in a.capture]
    print(json.dumps(evaluate(reports), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
