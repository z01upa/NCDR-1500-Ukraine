"""Author-only S8 byte-preserving relocation. Not a house-number encoder."""
import struct

if __package__:
    from .contract import read
else:
    from contract import read


def transplant_same_edge_domain(source, target, rd_count, iof_count, *, source_revision, target_revision):
    """Move an existing opaque section into an otherwise byte-identical parcel.

    This cannot add a new address dataset to a different graph or street table.
    Each revision is a pair of immutable, already validated RD and IOF bytes.
    """
    if (not all(type(revision) is tuple and len(revision) == 2 and
                all(type(domain) is bytes and domain for domain in revision)
                for revision in (source_revision, target_revision)) or
            source_revision != target_revision):
        raise ValueError("RD/IOF revisions are unbound or differ")
    rows = read(source, rd_count, iof_count)
    if not rows:
        raise ValueError("source has no S8 rows")
    if read(target, rd_count, iof_count):
        raise ValueError("target already has S8")
    start = struct.unpack_from("<H", source, 32)[0]
    end = struct.unpack_from("<H", source, 36)[0]
    width = end-start
    without = bytearray(source[:start]+source[end:])
    for index in (9,10):
        offset = struct.unpack_from("<H", without, index*4)[0]
        struct.pack_into("<H", without, index*4, offset-width)
    struct.pack_into("<H", without, 34, 0)
    if without != target:
        raise ValueError("non-S8 parcel bytes differ")
    out = bytearray(target[:start]+source[start:end]+target[start:])
    for index in (9,10):
        offset = struct.unpack_from("<H", out, index*4)[0]
        struct.pack_into("<H", out, index*4, offset+width)
    struct.pack_into("<H",out,34,len(rows))
    if bytes(out) != source or read(out,rd_count,iof_count) != rows:
        raise ValueError("opaque S8 relocation mismatch")
    return bytes(out)
