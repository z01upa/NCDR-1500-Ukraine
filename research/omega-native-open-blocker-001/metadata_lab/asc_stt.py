"""Read-only verifier for the observed ASC/STT logical framing."""

import argparse
import json
from pathlib import Path
import struct

HEADER = 94
ASC_DIRECTORY_BYTES = 104
STT_RECORD_BYTES = 114
MAX_LOGICAL = 64 * 1024 * 1024


def _logical_fields(data, expected_type):
    if not HEADER <= len(data) <= MAX_LOGICAL:
        raise ValueError("logical resource outside inspection size bounds")
    if not data.startswith(b"SIEMENS\x00"):
        raise ValueError("observed logical family signature missing")
    kind, rows, size = struct.unpack_from("<HII", data, 84)
    if kind != expected_type:
        raise ValueError("unexpected logical resource type")
    return rows, size


def inspect_pair(asc: bytes, stt: bytes) -> dict:
    """Compare uncompressed logical resources, without returning stock names."""
    name_rows, name_bytes = _logical_fields(asc, 18)
    states, stt_bytes = _logical_fields(stt, 13)
    if not 1 <= states <= 65536:
        raise ValueError("STT ordinals outside observed 16-bit field")
    if stt_bytes != len(stt) or len(stt) != HEADER + states * STT_RECORD_BYTES:
        raise ValueError("STT header or record extent mismatch")
    for ordinal in range(states):
        p = HEADER + ordinal * STT_RECORD_BYTES
        if struct.unpack_from("<H", stt, p)[0] != ordinal:
            raise ValueError("STT first word does not equal row ordinal")
    tag_start = HEADER + ASC_DIRECTORY_BYTES
    names_start = tag_start + name_rows
    if name_rows < states or len(asc) != names_start + name_bytes:
        raise ValueError("ASC header or logical region extent mismatch")
    group = -1
    last = None
    for tag in memoryview(asc)[tag_start:names_start]:
        if tag != last:
            group += 1
            if tag != group % 256:
                raise ValueError("ASC tag transition does not match wrapped group ordinal")
            last = tag
    if group + 1 != states:
        raise ValueError("ASC group count does not match STT ordinal count")
    names = asc[names_start:]
    if (not names or names[-1] != 0 or names.count(0) != name_rows
            or names.startswith(b"\0") or b"\0\0" in names):
        raise ValueError("ASC name count or termination does not match tag rows")
    return {
        "scope": "OBSERVED_ORIGINAL_LAYOUT_LAB_ONLY_NO_GO",
        "asc_name_rows": name_rows,
        "asc_string_bytes": name_bytes,
        "stt_rows": states,
        "tag_wraps": (states - 1) // 256,
        "directory_semantics": "UNESTABLISHED",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("asc_logical", type=Path)
    parser.add_argument("stt_logical", type=Path)
    args = parser.parse_args(argv)
    try:
        def bounded(path):
            with path.open("rb") as src:
                return src.read(MAX_LOGICAL + 1)
        r = inspect_pair(bounded(args.asc_logical), bounded(args.stt_logical))
    except (ValueError, OSError) as exc:
        parser.exit(2, f"ASC/STT probe: {exc}\n")
    print(json.dumps(r, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
