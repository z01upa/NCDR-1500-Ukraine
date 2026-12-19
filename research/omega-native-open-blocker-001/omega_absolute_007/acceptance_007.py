"""OMEGA 007 acceptance ledger. A laboratory report never approves a release."""
import argparse
import hashlib
import json
from pathlib import Path

BASE = "2875b66de35029b05fa3d7714e6a9797087bbc90"
GATES = (
    ("W32A registration", (), "Real CreateAPISet identity and completed RegisterAPISet slot 20, captured in a fresh unmodified guest"),
    ("ROM file read", (1,), "Real handle and 64 bytes from offset 0 of the pinned ROM file in the same session; close and reopen observed"),
    ("Original BeNeLux open", (2,), "Original optical media and real file/provider read, verified against the pinned p80 read-only reference"),
    ("Original region registered", (3,), "Data Manager publishes live original region after checks; file open alone is insufficient"),
    ("Original Atlas frame", (4,), "Actual pixels from original stock Atlas surface with frame provenance"),
    ("Original native route", (4,), "Original stock route with verified destination, graph and route records"),
    ("Author resources opened", (3, 4), "Stock provider opens full author MP0 and FEA; header leaf is insufficient"),
    ("Kharkiv and Pisochyn registration", (7,), "Live region identity and provider activation on both author areas"),
    ("Author Atlas frame", (5, 8), "Stock Atlas produces verified pixels for Kharkiv and Pisochyn"),
    ("Full address search", (8,), "Stock return includes the requested locality, street and source-backed house number"),
    ("Address to physical edge", (10,), "Stock destination points to the audited physical key in that exact graph, with position verified"),
    ("Author native route", (6, 11), "Stock route returns a verified connected edge sequence on author data"),
    ("Maneuvers and voice", (12,), "Confirmed stock maneuver outputs and corresponding played voice prompts"),
    ("Intercity routing", (12, 13), "Verified stock routes for instructed intercity controls"),
    ("Acceptance ISO", (9, 14), "Separate approved acceptance profile and reproducible image with layout readback"),
    ("Physical acceptance", (15,), "Approved stationary test on untouched vehicle unit, separately recorded"),
    ("Universal compilation", (16,), "Independent region build and acceptance with versioned source, provenance and regression results"),
)

def digest(path):
    with path.open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()

def build(root):
    # Supporting JSON evidence is identified, not trusted as an approval channel.
    files = []
    for f in sorted(root.rglob("*.json")):
        if f.is_symlink() or not f.is_file():
            raise ValueError(f"not a regular proof file: {f.name}")
        if f.name in {"ACCEPTANCE-007.json", "SHA256-MANIFEST.json"}:
            continue
        files.append({"path": f.relative_to(root).as_posix(), "sha256": digest(f)})
    return {"base": BASE, "status": "BLOCKER 001 / NO_GO", "confirmed": 0,
            "first_unconfirmed_gate": 1, "iso_created": False,
            "gates": [{"gate": i, "name": name, "unconfirmed_prerequisites": deps,
                       "required_observation": proof, "status": "not_confirmed"}
                      for i, (name, deps, proof) in enumerate(GATES, 1)],
            "attached_json_files_not_live_approvals": files}

if __name__ == "__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("root",type=Path)
    print(json.dumps(build(ap.parse_args().root),indent=2,ensure_ascii=False,sort_keys=True))
