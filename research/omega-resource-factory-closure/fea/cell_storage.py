"""Experimental FEA directory/payload writer. Not a complete FEA container."""
from dataclasses import dataclass
from struct import pack
from typing import Iterable
import zlib

@dataclass(frozen=True)
class Cell:
    plain: bytes
    record_count: int

def emit_cells(cells: Iterable[Cell], payload_start: int) -> tuple[bytes, bytes]:
    """Encode the observed FEA cell rows plus the terminal next-offset."""
    if not 0 <= payload_start <= 0xffffffff:
        raise ValueError('payload offset')
    directory = bytearray()
    payload = bytearray()
    for cell in cells:
        if not isinstance(cell.plain, bytes) or bool(cell.record_count)!=bool(cell.plain):
            raise ValueError('empty cell disagreement')
        n=len(cell.plain)
        if not 0 <= cell.record_count <= 0xffff or n>0xffffffff:
            raise ValueError('directory field width')
        directory += pack('>IIH', payload_start+len(payload), n, cell.record_count)
        if not n:
            continue
        packed=zlib.compress(cell.plain,9)
        stored=packed if len(packed)<n else cell.plain
        if payload_start+len(payload)+len(stored)>0xffffffff:
            raise ValueError('terminal offset overflow')
        payload.extend(stored)
    directory += pack('>I',payload_start+len(payload))
    return bytes(directory),bytes(payload)
