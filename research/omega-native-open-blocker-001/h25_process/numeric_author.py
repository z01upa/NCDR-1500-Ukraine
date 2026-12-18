"""H25 detached S8/S9 numeric payload encoder. Never writes an MP0 or an address association."""
from dataclasses import dataclass
from enum import IntEnum


class Mode(IntEnum):
    EVEN = 0
    ODD = 1
    ANY = 2
    DISABLED = 3


@dataclass(frozen=True)
class Span:
    """Explicit slot in native traversal order, not a claim about the physical road side."""

    mode: Mode
    start: int
    end: int

    def __post_init__(self):
        if not isinstance(self.mode, Mode) or type(self.start) is not int or type(self.end) is not int:
            raise ValueError("mode and endpoints must be explicit typed integers")
        if self.mode == Mode.DISABLED:
            if (self.start, self.end) != (0, 0):
                raise ValueError("disabled slot cannot carry endpoints")
        elif not 0 < min(self.start, self.end) <= max(self.start, self.end) <= (1 << 26) + (1 << 17):
            raise ValueError("author endpoint outside positive native numeric domain")
        elif self.mode in (Mode.EVEN, Mode.ODD) and any(v % 2 != int(self.mode) for v in (self.start, self.end)):
            raise ValueError("both supplied endpoints must match their stated parity")


@dataclass(frozen=True)
class Payload:
    section: int
    data: bytes
    base: int
    delta: int


def _pack(section: int, base: int, delta: int, a: Mode, b: Mode) -> Payload:
    top = (base >> (16 if section == 8 else 24)) & 3
    u = delta % (1024 if section == 8 else 262144)
    ctrl = 4 * int(a) + int(b) + 16 * top
    low = (base & 65535).to_bytes(2, "little")
    if section == 8:
        data = bytes((ctrl + 64 * (u // 256), u % 256)) + low
    else:
        data = bytes((ctrl + 64 * (u // 65536), (base // 65536) % 256)) + low
        data += (u % 65536).to_bytes(2, "little")
    return Payload(section, data, base, delta)


def candidates(first: Span, second: Span) -> tuple[Payload, ...]:
    """Enumerate all conservative exact encodings, narrow first, then ascending raw anchor.

    The caller supplies both slots in native orientation. This function never deduces
    parity, side, address evidence, direction, a range from isolated points, or S5/RD.
    """
    if not isinstance(first, Span) or not isinstance(second, Span):
        raise ValueError("two explicit native slots required")
    active = tuple(s for s in (first, second) if s.mode != Mode.DISABLED)
    if not active:
        raise ValueError("no active numeric slot; use a separately proven S7 association")
    delta = active[0].end - active[0].start
    if any(s.end - s.start != delta for s in active):
        raise ValueError("active slots do not share a signed delta")
    anchors = set((active[0].start, active[0].start - 1))
    for s in active:
        anchors = {h for h in anchors if h + int(s.mode != Mode.ANY and h % 2 != int(s.mode)) == s.start}
    if not anchors:
        raise ValueError("active slots have no common anchor")
    fits = tuple(_pack(sect, h, delta, first.mode, second.mode)
                 for sect, b, d in ((8, 18, 10), (9, 26, 18))
                 if -(1 << (d - 1)) <= delta < 1 << (d - 1)
                 for h in sorted(anchors) if 0 <= h < 1 << b)
    if not fits:
        raise ValueError("no exact S8 or S9 representation")
    return fits


def encode(first: Span, second: Span, *, section: int | None = None) -> Payload:
    """Use minimum exact width, or a required width. This is author policy, not OEM policy."""
    if section is not None and (type(section) is not int or section not in (8, 9)):
        raise ValueError("required section must be 8, 9, or None")
    for result in candidates(first, second):
        if section is None or section == result.section:
            return result
    raise ValueError("no exact representation in required section")


def reverse_endpoints(span: Span) -> Span:
    """Numeric endpoint reversal ONLY; physical orientation and side reversal are not inferred."""
    return Span(span.mode, span.end, span.start)
