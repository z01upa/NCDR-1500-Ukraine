"""H5 shared lab-only ZIP1 writer; no stock logical metadata or activation."""

from hashlib import sha256
from struct import pack, unpack_from
import zlib

PAGE = 3072
LIMIT = 4 * 1024 * 1024
PROFILE = "H5_ZIP1_LOGICAL_LAB_ONLY"
CTY_PINS = {
    "82be58307fa5a3a3591344a8a76401c8e241cffad3d5a75945aa53328c95a195": (b"KHARKIV",),
    "8b14a5939dd9a3cb8a7ce79c397b6d639ac01ceff9588053c7d650eb04048762": (b"KHARKIV", b"PISOCHYN"),
}


def wrap(logical: bytes) -> bytes:
    """Wrap bounded, authored logical bytes in the H5 physical profile."""
    if type(logical) is not bytes or not 94 <= len(logical) <= LIMIT:
        raise ValueError("expected bounded authored logical bytes")
    chunks = []
    for pos in range(0, len(logical), PAGE):
        block = logical[pos:pos + PAGE]
        # Equal extents are decoded by a separate stored-block branch.
        for level in (9, 6, 1, 0):
            packed = zlib.compress(block, level)
            if len(packed) != len(block):
                chunks.append(packed)
                break
        else:
            raise ValueError("no unambiguous compressed representation")
    offsets = [16 + 4 * (len(chunks) + 1)]
    for chunk in chunks:
        offsets.append(offsets[-1] + len(chunk))
    return (pack("<4sIII", b"zip\x01", PAGE, len(logical), max(map(len, chunks)))
            + pack(f"<{len(offsets)}I", *offsets) + b"".join(chunks))


def compile_cty_labels(labels: tuple[bytes, ...]) -> bytes:
    """Build the known non-drivable city-label layout, not native CTY metadata."""
    if type(labels) is not tuple or any(type(x) is not bytes for x in labels) or labels not in CTY_PINS.values():
        raise ValueError("only the two covered city-label profiles are supported")
    records = b"".join(bytes(34) + label + bytes(144 - len(label)) for label in labels)
    out = b"SIEMENS\0" + bytes(76) + pack("<HII", 3, len(labels), 94 + len(records)) + records
    if sha256(out).hexdigest() not in CTY_PINS:
        raise ValueError("generated CTY did not match the historical layout")
    return out


def wrap_cty(logical: bytes) -> bytes:
    """Wrap only the two already-reviewed author CTY logical fixtures."""
    if type(logical) is not bytes or len(logical) not in (272, 450):
        raise ValueError("not a reviewed authored logical CTY")
    labels = CTY_PINS.get(sha256(logical).hexdigest())
    if labels is None or (
        logical[:84] != b"SIEMENS\0" + bytes(76)
        or unpack_from("<HII", logical, 84) != (3, len(labels), len(logical))
        or logical[94:] != b"".join(
            bytes(34) + label + bytes(144 - len(label)) for label in labels
        )
    ):
        raise ValueError("not a reviewed authored logical CTY")
    return wrap(logical)
