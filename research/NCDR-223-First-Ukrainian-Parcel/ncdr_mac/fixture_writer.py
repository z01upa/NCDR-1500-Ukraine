"""A non-OEM fixture format for testing reversible writer transactions."""
from pathlib import Path
import hashlib
import os
import struct
import tempfile
import zlib

MARKER = b"NCDR-SYNTH-1\0"
MAX = 4 << 20

def encode(raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX:
        raise ValueError("synthetic payload must be 1..4 MiB")
    return MARKER + struct.pack(">I", len(raw)) + hashlib.sha256(raw).digest() + zlib.compress(raw)

def decode(blob):
    if not blob.startswith(MARKER) or len(blob) < len(MARKER) + 37 or len(blob) > MAX + 4096:
        raise ValueError("not a supported synthetic fixture; OEM writing is disabled")
    offset = len(MARKER)
    expected = int.from_bytes(blob[offset:offset+4], "big")
    if not 0 < expected <= MAX: raise ValueError("invalid fixture size")
    stream = zlib.decompressobj()
    try: raw = stream.decompress(blob[offset+36:], expected+1)
    except zlib.error as err: raise ValueError("invalid fixture compression") from err
    if (len(raw) != expected or not stream.eof or stream.unused_data or stream.unconsumed_tail
            or hashlib.sha256(raw).digest() != blob[offset+4:offset+36]):
        raise ValueError("fixture integrity check failed")
    return raw

def modify(source, output, text, *, dry_run=True, expected_sha256=None):
    source, output = Path(source), Path(output)
    if output.suffix.lower() != ".ncdrfixture" or source.suffix.lower() != ".ncdrfixture":
        raise ValueError("synthetic inputs and outputs must end in .ncdrfixture; OEM writes disabled")
    if output.resolve() == source.resolve() or output.exists() or output.is_symlink():
        raise ValueError("output must be a separate, absent path")
    with source.open("rb") as stream:
        blob = stream.read(MAX + 4097)
    original = decode(blob)
    sha = hashlib.sha256(blob).hexdigest()
    if expected_sha256 and sha != expected_sha256: raise ValueError("input SHA-256 mismatch")
    if not dry_run and sha != expected_sha256: raise ValueError("write requires matching --expected-sha256")
    replacement = text.encode("utf-8")
    encoded = encode(replacement)
    result = dict(format="SYNTHETIC_ONLY_NOT_OEM", dry_run=dry_run, size_before=len(original),
                  size_after=len(replacement), input_sha256=sha, output_sha256=hashlib.sha256(encoded).hexdigest())
    if not dry_run:
        fd, name = tempfile.mkstemp(prefix=".ncdr-synthetic-", dir=output.parent)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(encoded); handle.flush(); os.fsync(handle.fileno())
            if decode(Path(name).read_bytes()) != replacement: raise ValueError("independent decode mismatch")
            # Open exclusively: concurrent file creation is never overwritten. Bytes staged
            # and verified above; an incomplete exclusive output is removed on failure.
            with output.open("xb") as handle:
                try:
                    handle.write(encoded); handle.flush(); os.fsync(handle.fileno())
                except BaseException:
                    output.unlink(); raise
            result["verified"] = True
        finally:
            Path(name).unlink(missing_ok=True)
    return result
