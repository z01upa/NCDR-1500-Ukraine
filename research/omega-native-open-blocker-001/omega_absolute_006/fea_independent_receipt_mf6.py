"""Reproduce the deterministic receipt of the independent synthetic FEA audit."""
from argparse import ArgumentParser
from hashlib import sha256
from itertools import permutations, product
import json
from pathlib import Path

import fea_tiles_mf6
from test_fea_independent_mf6 import build_config, digest_held_synthetic, reference


def receipt(repo):
    tiny = (-4, -3, 3, 2, 3, 4)
    endpoints = tuple(product(range(-4, 5), range(-3, 5)))
    losses = sum(reference(tiny, (start, end))[1] for start, end in permutations(endpoints, 2))
    _, doc = build_config()
    blob, metrics = fea_tiles_mf6.build(repo, doc)
    lines, labels, bridges = digest_held_synthetic(blob, doc)
    if blob != fea_tiles_mf6.build(repo, {**doc, "layers": [l[::-1] for l in doc["layers"]]})[0]:
        raise ValueError("synthetic input reorder changed the byte result")
    if blob[:88] != bytes(88) or metrics["sha256"] != sha256(blob).hexdigest():
        raise ValueError("held status or byte hash mismatch")
    return {
        "schema": "omega-006-fea-independent-synthetic-v1",
        "base": "8d6a884638d8426c2827a63d80ef1a1646106bfc",
        "scope": "offline_synthetic_geometry_and_held_bytes",
        "inputs_sha256": {
            "compiler": sha256(Path(fea_tiles_mf6.__file__).read_bytes()).hexdigest(),
            "test_oracle": sha256(Path(__file__).with_name("test_fea_independent_mf6.py").read_bytes()).hexdigest(),
            "synthetic_plan": sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        },
        "directed_small_grid_pairs": len(endpoints) * (len(endpoints) - 1),
        "rounded_point_only_small_grid_fragments": losses,
        "synthetic_source_line_records": sum(row["kind"] == "line190" for layer in doc["layers"] for row in layer),
        "independent_line_fragments_read": sum(lines.values()),
        "independent_labels_read": sum(labels.values()),
        "in_row_pen_up_breaks_read": bridges,
        "held_output": {"bytes": len(blob), "sha256": sha256(blob).hexdigest(), "first_88_bytes_zero": True},
        "native_provider_or_frame_observed": False,
        "release": "NO_GO",
    }


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("--repo", type=Path, required=True)
    print(json.dumps(receipt(p.parse_args().repo), sort_keys=True, indent=2))
