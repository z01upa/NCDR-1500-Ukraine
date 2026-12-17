"""Lab-only Address Factory: reassemble opaque S8 and bind reviewed IOF/IL."""
from hashlib import sha256
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "factory")]
from address_joint.verify import blocks
from release.address_structure_gate import PROFILE, gate
from iof.header_pair import header_checks
from s8.contract import read
from s8.writer import transplant_same_edge_domain
from tools.ncdr231_link.NATIVE_INTERPARCEL_LINKER import container

DONOR = {"MP0", "RD", "IOF"}
LOGICAL = {"TYP", "IOF", "IL"}


def _hash(blob):
    return sha256(blob).hexdigest()


def _parse_lab(data):
    if data[:18] != b"(*$SIEMENS&^)NO_GO":
        raise ValueError("only authored NO_GO MP0 containers are supported")
    logical = tuple(blocks(data))
    boxes = tuple(struct.unpack_from("<4i", data, 114+24*i) for i in range(len(logical)))
    if _pack(boxes, logical) != data:
        raise ValueError("only canonical laboratory MP0 layout is supported")
    return boxes, logical


def _pack(boxes, parcels):
    keys = tuple(f"lab-{i:05d}" for i in range(len(boxes)))
    result, order = container({k: (box, raw) for k, box, raw in zip(keys, boxes, parcels)})
    if len(order) != len(keys) or tuple(order) != keys:
        raise ValueError("MP0 parcel order would change")
    return result


def reassemble(base, logical, donor, *, base_mp0_pin, donor_pins, final_profile_pins, joint_review):
    """Assemble only an independently reviewed deterministic laboratory candidate.

    base is the staged 8-resource profile before S8 restoration. logical is the
    authored TYP/IOF/IL input whose independent pins and ordered rows are in
    joint_review. donor is an exact independently pinned lab MP0/RD/IOF revision
    with already observed S8; it cannot import rows from a different graph,
    street domain or IOF. No input may be treated as native evidence.
    """
    if set(base) != PROFILE or set(logical) != LOGICAL or set(donor) != DONOR:
        raise ValueError("incomplete Address Factory inputs")
    if _hash(base["MP0"]) != base_mp0_pin:
        raise ValueError("wrong pinned base MP0")
    if {k: _hash(v) for k, v in donor.items()} != donor_pins:
        raise ValueError("wrong pinned S8 donor revision")
    rd, io, il = base["RD"], logical["IOF"], logical["IL"]
    target_revision = rd, io
    source_revision = donor["RD"], donor["IOF"]
    if target_revision != source_revision:
        raise ValueError("opaque S8 donor RD/IOF domains differ")
    domain, _ = header_checks(rd, io, il)
    source_boxes, sources = _parse_lab(donor["MP0"])
    target_boxes, targets = _parse_lab(base["MP0"])
    if source_boxes != target_boxes:
        raise ValueError("opaque S8 donor parcel domains differ")
    restored, moved = [], 0
    for source, target in zip(sources, targets):
        existing = read(target, domain, domain)
        offered = read(source, domain, domain)
        if source == target:
            restored.append(target)
        elif offered and not existing:
            restored.append(transplant_same_edge_domain(
                source, target, domain, domain,
                source_revision=source_revision, target_revision=target_revision))
            moved += len(offered)
        else:
            raise ValueError("S8 state or non-S8 content differs")
    if not moved:
        raise ValueError("no independently reviewed opaque S8 to restore")
    output = _pack(target_boxes, restored)
    staged = {**base, "MP0": output}
    joint = {"MP0": output, "RD": rd, **logical}
    proof = gate(staged, final_profile_pins, joint, joint_review)
    return staged, dict(logical), dict(
        proof,
        base_mp0_sha256=base_mp0_pin,
        source_pins=dict(donor_pins),
        s8_restored_rows=moved,
        s8_house_semantics_verified=False,
        implicit_list_expansion_verified=False,
        operation="same_literal_edge_and_rd_iof_domains_only",
    )


def compile_reviewed(base, donor, *, build_pair, base_mp0_pin, donor_pins,
                     final_profile_pins, joint_review):
    """Compose both writers; unknown S8 semantics and implicit lists stay external.

    build_pair receives exact baseline MP0/RD bytes and returns the logical
    TYP/IOF/IL mapping. This is an adapter boundary, not a trust boundary: the
    independent joint pins, ordered rows, and read-back below apply to its result.
    """
    if set(base) != PROFILE or _hash(base['MP0']) != base_mp0_pin:
        raise ValueError('wrong pinned base profile')
    return reassemble(base, build_pair(base['MP0'], base['RD']), donor,
                      base_mp0_pin=base_mp0_pin, donor_pins=donor_pins,
                      final_profile_pins=final_profile_pins, joint_review=joint_review)
