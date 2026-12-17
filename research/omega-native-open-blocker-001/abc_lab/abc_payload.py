"""Laboratory reader and byte-table writer for the confirmed ABC payload.

The writer emits a fragment, never a complete ABC. No OEM header or footer is
copied. This package makes no assertions about glyphs, code pages or licensing.
"""
import argparse
import hashlib
import json
from pathlib import Path

PREFIX = 94
MIN_BYTES = 95
MAX_BYTES = 349
MAX_PAYLOAD = MAX_BYTES - MIN_BYTES


def read_abc(data: bytes) -> bytes:
    """Isolate the ordered bytes seen by the traced stock read operation."""
    if not MIN_BYTES <= len(data) <= MAX_BYTES:
        raise ValueError("ABC size outside the traced arithmetic window")
    return data[PREFIX:-1]


def composer_charset_utf16le(data: bytes) -> bytes:
    """Model the byte widening after a complete ABC read, not read success."""
    payload = read_abc(data).partition(b"\0")[0]
    wide = bytearray(2 * (len(payload) + 1))
    wide[0:2 * len(payload):2] = payload
    return bytes(wide)


def inspect_abc(data: bytes) -> dict:
    """Report dimensions and hashes without exposing original payload bytes."""
    payload = read_abc(data)
    wide = composer_charset_utf16le(data)
    body_bytes = len(data) - PREFIX
    word86 = int.from_bytes(data[86:90], "little")
    word90 = int.from_bytes(data[90:94], "little")
    return {
        "status": "LAB_ONLY_NO_GO",
        "file_bytes": len(data),
        "file_sha256": hashlib.sha256(data).hexdigest(),
        "payload_offset": PREFIX,
        "payload_bytes": len(payload),
        "composer_units_before_nul": len(wide) // 2 - 1,
        "composer_utf16le_sha256": hashlib.sha256(wide).hexdigest(),
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "opaque_prefix_sha256": hashlib.sha256(data[:PREFIX]).hexdigest(),
        "opaque_suffix_sha256": hashlib.sha256(data[-1:]).hexdigest(),
        "envelope_observations": {
            "word_84_u16le": int.from_bytes(data[84:86], "little"),
            "word_86_u32le": word86,
            "word_90_u32le": word90,
            "bytes_after_prefix_including_suffix": body_bytes,
            "word_86_matches_body_bytes": word86 == body_bytes,
            "word_90_matches_body_bytes": word90 == body_bytes,
            "suffix_is_ascii_colon": data[-1] == 0x3A,
        },
        "nul_entries": payload.count(0),
        "distinct_entries": len(set(payload)),
        "high_bit_entries": sum(b >= 128 for b in payload),
    }


def write_lab_payload(entries: list[int]) -> bytes:
    """Encode a nonempty, explicitly ordered lab byte table, not an ABC file.

    Non-NUL and distinct-byte constraints are this writer's conservative
    profile; they are not claimed as global Siemens input rules.
    """
    if type(entries) is not list or not 1 <= len(entries) <= MAX_PAYLOAD:
        raise ValueError("provide 1 to 254 lab byte entries")
    if any(type(b) is not int or not 1 <= b <= 255 for b in entries):
        raise ValueError("entries must be non-NUL integers in 1..255")
    if len(set(entries)) != len(entries):
        raise ValueError("lab entries must be distinct")
    return bytes(entries)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    inspect = sub.add_parser("inspect")
    inspect.add_argument("original", type=Path)
    write = sub.add_parser("write-lab-payload")
    write.add_argument("entries_json", type=Path)
    write.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "inspect":
            with args.original.open("rb") as src:
                result = inspect_abc(src.read(MAX_BYTES + 1))
        else:
            if args.output.suffix.lower() != ".payload":
                raise ValueError("output must be a .payload fragment")
            with args.entries_json.open("rb") as src:
                raw = src.read(8193)
            if len(raw) > 8192:
                raise ValueError("JSON exceeds the lab input limit")
            data = write_lab_payload(json.loads(raw))
            with args.output.open("xb") as dst:
                dst.write(data)
            result = {"status": "LAB_ONLY_NO_GO", "payload_bytes": len(data),
                      "payload_sha256": hashlib.sha256(data).hexdigest()}
    except (ValueError, OSError, RecursionError) as exc:
        parser.exit(2, f"ABC lab: {exc}\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
