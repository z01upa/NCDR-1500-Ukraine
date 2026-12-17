"""Bounded ZIP1 index inspector and lab-only derived metadata fragment."""

import argparse
import json
from pathlib import Path
from struct import Struct

HEADER = Struct("<4sIII")
OFFSET = Struct("<I")
MAX_INDEX_ENTRIES = 1_048_576


def inspect_block_span(stream):
    if stream.tell() != 0:
        raise ValueError("expected complete ZIP1 stream at offset zero")
    data = stream.read(HEADER.size)
    if len(data) != HEADER.size:
        raise ValueError("truncated ZIP1 header")
    magic, span, size, declared = HEADER.unpack(data)
    if magic != b"zip\x01" or not span or not size:
        raise ValueError("not a nonempty ZIP1 stream")
    stream.seek(0, 2)
    end = stream.tell()
    blocks = (size + span - 1) // span
    if blocks > MAX_INDEX_ENTRIES:
        raise ValueError("ZIP1 index exceeds laboratory bound")
    table_end = HEADER.size + (blocks + 1) * OFFSET.size
    if table_end + blocks > end:
        raise ValueError("ZIP1 table and minimum payload exceed file")
    stream.seek(HEADER.size)

    def offset():
        word = stream.read(OFFSET.size)
        if len(word) != OFFSET.size:
            raise ValueError("truncated ZIP1 offset table")
        return OFFSET.unpack(word)[0]

    prev = offset()
    if prev != table_end:
        raise ValueError("ZIP1 first offset does not follow table")
    maximum = 0
    for _ in range(blocks):
        nxt = offset()
        if not prev < nxt <= end:
            raise ValueError("ZIP1 offsets not increasing and in bounds")
        maximum = max(maximum, nxt - prev)
        prev = nxt
    if prev != end:
        raise ValueError("ZIP1 terminal offset differs from file length")
    return {
        "scope": "LAB_ONLY_NO_GO",
        "blocks": blocks,
        "header_word_12": declared,
        "matches_observed_profile": declared == maximum,
        "metadata_fragment": {"offset": 12, "u32le_value": maximum},
        "payload_decoded": False,
        "runtime_use_verified": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("resource", type=Path)
    parser.add_argument("--require-match", action="store_true")
    args = parser.parse_args(argv)
    try:
        with args.resource.open("rb") as source:
            report = inspect_block_span(source)
        if args.require_match and not report["matches_observed_profile"]:
            raise ValueError("word +12 differs from largest indexed compressed span")
    except (ValueError, OSError) as exc:
        parser.exit(2, f"ZIP1 metadata: {exc}\n")
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
