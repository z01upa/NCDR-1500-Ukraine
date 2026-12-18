"""H10 adapter to the H6 fragment writer. No full resource is emitted."""
from hashlib import sha256
import re

from regional_metadata import abc_fragments

HEX=re.compile(r"[0-9a-f]{64}")


def pinned_bytes(value,wanted,label):
    if type(value) is not bytes or type(wanted) is not str or not HEX.fullmatch(wanted) or (
        sha256(value).hexdigest()!=wanted
    ):
        raise ValueError(f"{label}: evidence/profile hash differs")


def compile_reviewed(order, terminal, storage, *, order_pin, storage_pin, reviewed_terminal):
    """Lab only: requires an externally reviewed order, raw coverage, and explicit terminal."""
    pinned_bytes(order,order_pin,"ordered repertoire")
    pinned_bytes(storage,storage_pin,"storage domain")
    if type(reviewed_terminal) is not int or terminal!=reviewed_terminal:
        raise ValueError("terminal is unreviewed")
    if not storage or len(storage)!=len(set(storage)) or 0 in storage:
        raise ValueError("storage domain must be distinct nonzero observed bytes")
    h,b=abc_fragments(order,trailing_byte=terminal)
    if set(storage)-set(b):
        raise ValueError("storage not covered by this explicit lab contract")
    return {"header_84_94":h,"body_94_eof":b,"native_prefix":None}


def verify_detached(parts, *, reviewed_order, reviewed_terminal, storage):
    """Independent parse; the table is an ordered repertoire, not the UI engine."""
    if set(parts)!={"header_84_94","body_94_eof","native_prefix"} or parts["native_prefix"] is not None:
        raise ValueError("unexpected complete-header claim")
    h,b=parts["header_84_94"],parts["body_94_eof"]
    if (type(h) is not bytes or type(b) is not bytes or len(h)!=10 or not 2<=len(b)<=255 or
        h[:2]!=b"\x1c\x00" or int.from_bytes(h[2:6],"little")!=len(b) or
        int.from_bytes(h[6:10],"little")!=len(b) or 0 in b or len(set(b))!=len(b)):
        raise ValueError("invalid detached extent")
    if type(reviewed_terminal) is not int or b[-1]!=reviewed_terminal or b[:-1]!=reviewed_order:
        raise ValueError("terminal or ordered repertoire differs")
    if type(storage) is not bytes or not storage or 0 in storage or len(set(storage))!=len(storage) or set(storage)-set(b):
        raise ValueError("invalid detached storage contract")
    return {"stored_not_in_repertoire":sorted(set(storage)-set(b[:-1])),
            "native_accepted":False,"full_abc_emitted":False}


def latin_projection():
    """Eight-original space, uppercase, digit subsequence, not a complete ordered repertoire."""
    return b" " + bytes(range(ord("A"),ord("Z")+1)) + b"0123456789"
