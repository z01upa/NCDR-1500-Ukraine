"""Explicit, provenance-bound STT upper-group planning. Never writes stock bytes."""
from dataclasses import dataclass
from hashlib import sha256
import json
import re

HEX256=re.compile(r"[0-9a-f]{64}")
KEY=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,95}")
SCOPE="DETACHED_STT_UPPER_GROUP_LAB_ONLY"


@dataclass(frozen=True)
class UpperGroup:
    key: str
    source: str
    source_sha256: str


def digest(value):
    return sha256(json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def _hex(value):
    return type(value) is str and HEX256.fullmatch(value) is not None


def _key(value):
    return type(value) is str and KEY.fullmatch(value) is not None


def plan_upper_groups(*, revision_sha256, h7_control_sha256, ordered_groups, stt_parent_keys):
    """Project explicit group order into lab ordinals; no geographic inference.

    The caller supplies reviewed prior hashes. This function validates structure,
    not authenticity of its documentary sources; bind returned receipt to a
    reviewed external pin. Native author allocation is not supported.
    """
    if not _hex(revision_sha256) or not _hex(h7_control_sha256):
        raise ValueError("must bind the exact profile and H7 control")
    if type(ordered_groups) is not tuple or not 1<=len(ordered_groups)<=65536:
        raise ValueError("missing or unbounded ordered group register")
    if type(stt_parent_keys) is not tuple or not 1<=len(stt_parent_keys)<=65536:
        raise ValueError("requires explicit ordered STT-row parents")
    keys=[]
    lineage=[]
    for g in ordered_groups:
        if type(g) is not UpperGroup or not _key(g.key) or not _hex(g.source_sha256) or (
            type(g.source) is not str or not g.source.strip() or len(g.source)>300
        ):
            raise ValueError("each explicit group requires source lineage")
        keys.append(g.key)
        lineage.append({"group":g.key,"source":g.source,"source_sha256":g.source_sha256})
    if len(set(keys))!=len(keys) or any(not _key(key) for key in stt_parent_keys):
        raise ValueError("invalid or duplicate group identity")
    ordinal={key:i for i,key in enumerate(keys)}
    if set(stt_parent_keys)!=set(ordinal):
        raise ValueError("unknown or unreferenced group")
    values=[ordinal[k] for k in stt_parent_keys]
    if any(a>b for a,b in zip(values,values[1:])):
        raise ValueError("STT order contradicts the supplied group register")
    receipt={"scope":SCOPE,"revision_sha256":revision_sha256,"h7_control_sha256":h7_control_sha256,
             "ordered_group_lineage":lineage,"stt_parent_keys":list(stt_parent_keys),"lab_ordinals":values,
             "stt_plus_60_native":None,"native_accepted":False,"release":"NO_GO"}
    return receipt,digest(receipt)


def verify_receipt(receipt, *, expected_digest, expected_revision, expected_control):
    """Independently reconstruct lab ranks from the externally pinned receipt."""
    fields={"scope","revision_sha256","h7_control_sha256","ordered_group_lineage",
            "stt_parent_keys","lab_ordinals","stt_plus_60_native","native_accepted","release"}
    if type(receipt) is not dict or set(receipt)!=fields or not _hex(expected_digest) or digest(receipt)!=expected_digest:
        raise ValueError("unreviewed receipt")
    if (receipt["scope"]!=SCOPE or receipt["revision_sha256"]!=expected_revision or
        receipt["h7_control_sha256"]!=expected_control or receipt["native_accepted"] is not False or
        receipt["stt_plus_60_native"] is not None or receipt["release"]!="NO_GO"):
        raise ValueError("invalid scope, revision, control, or claim")
    rows=receipt["ordered_group_lineage"]
    parents=receipt["stt_parent_keys"]
    if type(rows) is not list or type(parents) is not list or type(receipt["lab_ordinals"]) is not list or (
        any(type(g) is not dict or set(g)!={"group","source","source_sha256"} for g in rows) or
        any(not _key(key) for key in parents) or
        any(type(v) is not int for v in receipt["lab_ordinals"])
    ):
        raise ValueError("wrong receipt schema")
    positions=[g["group"] for g in rows]
    if not 1<=len(positions)<=65536 or not 1<=len(parents)<=65536 or (
        len(set(positions))!=len(positions) or set(parents)!=set(positions) or
        any(not _key(g["group"]) or not _hex(g["source_sha256"]) or type(g["source"]) is not str or
            not g["source"].strip() or len(g["source"])>300 for g in rows)
    ):
        raise ValueError("unresolved group lineage")
    ranks=dict(zip(positions,range(len(positions)),strict=True))
    calculated=[ranks[key] for key in parents]
    if calculated!=receipt["lab_ordinals"] or sorted(calculated)!=calculated:
        raise ValueError("detached ordinal mismatch")
    return tuple(calculated)
