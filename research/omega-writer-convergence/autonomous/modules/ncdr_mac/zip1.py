"""Strict read-only NCDx ZIP1 envelope support adapted from the existing project reader."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import io
import struct
from typing import BinaryIO, Iterator
import zlib

MAGIC = b"zip\x01"
HEADER_BYTES = 16
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_LOGICAL_BYTES = 256 * 1024 * 1024
MAX_BLOCK_BYTES = 64 * 1024
MAX_COMPRESSED_BLOCK_BYTES = 1024 * 1024
MAX_BLOCKS = 1_000_000

class NcdxContainerError(ValueError):
    """A physical or logical ZIP1 envelope invariant was violated."""

@dataclass(frozen=True)
class ContainerIndex:
    block_size_bytes: int
    logical_size_bytes: int
    opaque_header_u32_le: int
    physical_size_bytes: int
    offsets: tuple[int, ...]

    @property
    def block_count(self) -> int:
        return len(self.offsets) - 1

def read_index(stream: BinaryIO, *, max_file_bytes: int = MAX_FILE_BYTES,
               max_logical_bytes: int = MAX_LOGICAL_BYTES,
               max_blocks: int = MAX_BLOCKS) -> ContainerIndex:
    """Validate the header and complete absolute-offset table."""
    if not stream.seekable():
        raise NcdxContainerError("container input must be seekable")
    stream.seek(0, io.SEEK_END)
    physical_size = stream.tell()
    stream.seek(0)
    if physical_size < HEADER_BYTES or physical_size > max_file_bytes:
        raise NcdxContainerError("physical size outside accepted range")
    header = stream.read(HEADER_BYTES)
    if len(header) != HEADER_BYTES or header[:4] != MAGIC:
        raise NcdxContainerError("ZIP1 magic or header missing")
    block_size, logical_size, opaque_word = struct.unpack_from("<III", header, 4)
    if not 0 < block_size <= MAX_BLOCK_BYTES or not 0 < logical_size <= max_logical_bytes:
        raise NcdxContainerError("declared block or logical size outside accepted range")
    n = (logical_size + block_size - 1) // block_size
    if n > max_blocks or HEADER_BYTES + 4*(n+1) > physical_size:
        raise NcdxContainerError("invalid absolute-offset table size")
    encoded_offsets = stream.read(4*(n+1))
    if len(encoded_offsets) != 4*(n+1):
        raise NcdxContainerError("truncated absolute-offset table")
    offsets = struct.unpack(f"<{n+1}I", encoded_offsets)
    if offsets[0] != HEADER_BYTES+4*(n+1) or offsets[-1] != physical_size:
        raise NcdxContainerError("absolute-offset table does not exactly span the payload")
    if any(not 0 < b-a <= MAX_COMPRESSED_BLOCK_BYTES for a,b in zip(offsets,offsets[1:])):
        raise NcdxContainerError("invalid compressed block extent")
    return ContainerIndex(block_size, logical_size, opaque_word, physical_size, offsets)

def _validate_page_profile(page_profile: str) -> None:
    if page_profile not in ("zlib_only", "native_equal_size_stored"):
        raise NcdxContainerError("unsupported ZIP1 page profile")


def _read_block(stream: BinaryIO, index: ContainerIndex, page: int, page_profile: str) -> bytes:
    start, end = index.offsets[page:page+2]
    expected = min(index.block_size_bytes, index.logical_size_bytes-page*index.block_size_bytes)
    stream.seek(start)
    packed = stream.read(end-start)
    if len(packed) != end-start:
        raise NcdxContainerError(f"truncated block {page}")
    # Native type-26 range reader uses the stored path when physical and
    # expected lengths are equal. Select this profile explicitly: never
    # turn a failed zlib page into a stored page by fallback.
    if page_profile == "native_equal_size_stored" and len(packed) == expected:
        return packed
    decoder = zlib.decompressobj()
    try:
        block = decoder.decompress(packed, expected+1)
    except zlib.error as exc:
        raise NcdxContainerError(f"invalid zlib stream at block {page}") from exc
    if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail or len(block)!=expected:
        raise NcdxContainerError(f"block {page} violates its declared output size")
    return block

def iter_decoded_blocks(stream: BinaryIO, index: ContainerIndex, *,
                        page_profile: str = "zlib_only") -> Iterator[tuple[int, bytes]]:
    """Validate all pages and yield (logical offset, decoded bytes)."""
    _validate_page_profile(page_profile)
    for page in range(index.block_count):
        yield page*index.block_size_bytes, _read_block(stream,index,page,page_profile)

def read_window(stream: BinaryIO, index: ContainerIndex, offset: int, size: int,
                *, max_window_bytes: int = 4*1024*1024,
                page_profile: str = "zlib_only") -> bytes:
    """Exact bounded window; only touched pages are decoded and checked.

    The index must belong to the same immutable open stream. Use
    iter_decoded_blocks if evidence must include unrequested pages.
    """
    _validate_page_profile(page_profile)
    if (type(offset) is not int or type(size) is not int or offset<0 or size<0
            or size>max_window_bytes or offset+size>index.logical_size_bytes):
        raise NcdxContainerError("logical window is outside accepted range")
    if not size:
        return b""
    psize=index.block_size_bytes
    end=offset+size
    out=bytearray()
    for page in range(offset//psize,(end-1)//psize+1):
        start=page*psize
        block=_read_block(stream,index,page,page_profile)
        out.extend(block[max(0,offset-start):min(len(block),end-start)])
    if len(out)!=size:
        raise NcdxContainerError("logical window decoded to wrong length")
    return bytes(out)

def decode_bytes(encoded: bytes, *, max_file_bytes: int = MAX_FILE_BYTES,
                 max_logical_bytes: int = MAX_LOGICAL_BYTES) -> tuple[ContainerIndex, bytes]:
    stream=io.BytesIO(encoded)
    index=read_index(stream,max_file_bytes=max_file_bytes,max_logical_bytes=max_logical_bytes)
    return index,b"".join(block for _,block in iter_decoded_blocks(stream,index))

def describe_file(path) -> dict[str,int|str]:
    """Validate all pages and return physical/logical hashes without copying source data."""
    physical,logical=hashlib.sha256(),hashlib.sha256()
    with path.open("rb") as stream:
        index=read_index(stream)
        count=0
        stream.seek(0)
        for b in iter(lambda:stream.read(1024*1024),b""):
            count+=len(b)
            if count>index.physical_size_bytes:
                raise NcdxContainerError("physical file changed while reading")
            physical.update(b)
        if count!=index.physical_size_bytes:
            raise NcdxContainerError("physical file changed while reading")
        for _,block in iter_decoded_blocks(stream,index):
            logical.update(block)
    return {
        "profile":"ZIP1_ENVELOPE_ONLY","block_bytes":index.block_size_bytes,
        "block_count":index.block_count,"physical_bytes":index.physical_size_bytes,
        "logical_bytes":index.logical_size_bytes,"opaque_header_word":index.opaque_header_u32_le,
        "physical_sha256":physical.hexdigest(),"logical_sha256":logical.hexdigest(),
    }
