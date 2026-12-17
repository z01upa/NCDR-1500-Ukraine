"""Author-only PTP fields and PTI label slots. No record envelope or root."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack, unpack_from


def _slot(data, fill):
    if type(data) is not bytes or not data or len(data) >= 37 or b"\0" in data:
        raise ValueError("author must supply 1–36 non-NUL bytes")
    return (data + b"\0").ljust(37, fill)


@dataclass(frozen=True)
class PtpCategoryFields:
    key_be: bytes
    name_slot: bytes


def compile_authored_category_fields(code, label):
    if type(code) is not int or not 0 <= code < 0xFFFF:
        raise ValueError("code must be a 16-bit integer other than the observed root")
    return PtpCategoryFields(pack(">H", code), _slot(label, b"\0"))


def compile_authored_pti_labels(labels):
    if type(labels) is not tuple or len(labels) != 12:
        raise ValueError("provide 12 explicitly authored label byte strings")
    return b"".join(_slot(value, b"_") for value in labels)


def ptp_fields_for_pdx(logical, *, pinned_sha256):
    """Extract fields in authored PDX order. Offset gaps and root stay absent."""
    if type(logical) is not bytes or not 158 <= len(logical) <= 4 * 1024 * 1024:
        raise ValueError("PDX logical extent outside this laboratory profile")
    if sha256(logical).hexdigest() != pinned_sha256:
        raise ValueError("PDX edition mismatch")
    if not logical.startswith(b"SIEMENS\0") or unpack_from("<H", logical, 84)[0] != 26:
        raise ValueError("unexpected PDX type")
    hdr = unpack_from(">6i10I", logical, 94)
    count, pos, end = hdr[6], hdr[7], hdr[9]
    if not 0 < count < 65535 or not 158 <= pos < end <= len(logical):
        raise ValueError("PDX catalogue bounds")
    found = []
    seen = set()
    for _ in range(count):
        stop = logical.find(b"\0", pos, min(end, pos + 37))
        if stop < 0 or stop + 42 > end:
            raise ValueError("incomplete PDX category record")
        code = unpack_from(">I", logical, stop + 1)[0]
        if code in seen:
            raise ValueError("repeated category ID")
        found.append(compile_authored_category_fields(code, logical[pos:stop]))
        seen.add(code)
        pos = stop + 42
    if pos != end:
        raise ValueError("surplus bytes at catalogue end")
    return tuple(found)
