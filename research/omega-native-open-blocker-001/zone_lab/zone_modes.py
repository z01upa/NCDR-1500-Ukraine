"""Inspect the ten evidenced NaviDB mode bytes; emit only lab fragments."""

import argparse
import json
from pathlib import Path

SELECTORS = ("ABC", "CTY", "CT", "CL", "RD", "RT", "RL", "IL", "IOF", "PDX")
OFFSETS = (29, 4, 21, 20, 1, 23, 22, 24, 25, 27)
WINDOW = 77


def parse_availability_mask(token: bytes) -> int:
    """Conservative lab parser for the observed ASCII availability digits."""
    if not token or any(not 48 <= ch <= 55 for ch in token):
        raise ValueError("expected availability digits 0..7")
    mask = 0
    for ch in token:
        mask |= 1 << (ch - 48)
    return mask


def regional_stage_count(mask: int) -> int:
    """Model the observed NavigationRem reducer, not optical admission."""
    counts = {1: 1, 3: 2, 7: 3, 15: 4, 31: 5}
    if type(mask) is not int or mask not in counts:
        raise ValueError("unsupported regional stage mask")
    return counts[mask]


def inspect_mode_window(data: bytes) -> dict:
    """Model the observed prefix scan, not admission of an entire config."""
    window = data[:WINDOW]
    prefix_end = 0
    while prefix_end < len(window) and 0x41 <= window[prefix_end] <= 0x7A:
        prefix_end += 1
    anchor = window.find(b" ", prefix_end + 24)
    if anchor < 0 or anchor + max(OFFSETS) >= len(window):
        raise ValueError("ten mode fields are outside the observed read window")
    return {
        "scope": "LAB_ONLY_NO_GO",
        "anchor": anchor,
        "observed_modes": {
            key: window[anchor + offset] - 48
            for key, offset in zip(SELECTORS, OFFSETS)
        },
    }


def encode_mode_fragment(modes: dict) -> dict:
    """Serialize only offsets and digit bytes; do not emit a complete CFG."""
    if not isinstance(modes, dict) or set(modes) != set(SELECTORS):
        raise ValueError("expected exactly the ten named selectors")
    if any(type(modes[key]) is not int or modes[key] not in (1, 4)
           for key in SELECTORS):
        raise ValueError("authoring limited to observed modes 1 and 4")
    return {
        "scope": "SELECTOR_FRAGMENT_LAB_ONLY",
        "anchor": "separator-before-mode-tail",
        "digits": {str(offset): str(modes[key])
                   for key, offset in zip(SELECTORS, OFFSETS)},
    }


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON selector")
        result[key] = value
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("inspect", "fragment"))
    parser.add_argument("input", type=Path)
    args = parser.parse_args(argv)
    try:
        with args.input.open("rb") as src:
            if args.operation == "inspect":
                result = inspect_mode_window(src.read(WINDOW))
            else:
                raw = src.read(4097)
                if len(raw) > 4096:
                    raise ValueError("selector JSON exceeds the input limit")
                result = encode_mode_fragment(
                    json.loads(raw, object_pairs_hook=_unique_object))
    except (ValueError, OSError, RecursionError) as exc:
        parser.exit(2, f"mode fragment: {exc}\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
