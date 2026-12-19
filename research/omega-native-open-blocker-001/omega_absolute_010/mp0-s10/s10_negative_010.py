#!/usr/bin/env python3
"""Test physically coherent but wrong S10, S4, S7 and mixed graph candidates."""
from pathlib import Path
from struct import Struct, pack_into, unpack_from
import tempfile
import zlib

from s10_common_010 import ATOMS, MANIFEST, OUTPUT, canonical, digest, source_inputs
from s10_mp0_010 import arguments, publish
from s10_readback_010 import independent


def transform(source, blob, document, p, editor):
    """Repack one selected valid parcel; treat whole-run bytes as disposable."""
    cat = list(document)
    order = source.order
    new = bytearray()
    dataoff = 114+28*len(cat)
    for k in order:
        row = cat[k]
        logical = row[5]
        if k==p:
            page = bytearray(editor)
            logical = len(page)
            compressed = zlib.compress(page,9)
            block = compressed if len(compressed)<len(page) else page
        else:
            off,_,stored = row[4:]
            block = blob[off:off+stored]  # already verified held bytes, not an OEM image
        cat[k] = (*row[:4],dataoff+len(new),logical,len(block))
        new.extend(block)
    row = Struct("<iiiiIHH")
    return (blob[:114] + b"".join(row.pack(*r) for r in cat) +
            blob[114+24*len(cat):dataoff] + bytes(new))


def run(source, root):
    reference,decoded = independent(source,root)
    valid_blob = (root/OUTPUT).read_bytes()
    original_claim = source.wire.json_strict((root/MANIFEST).read_bytes())
    witness = (root/ATOMS).read_bytes()
    n = reference["parcels"]
    descriptors = [unpack_from("<iiiiIHH",valid_blob,114+24*k) for k in range(n)]
    original_head,sep,body = witness.partition(b"\n")
    head_record = source.wire.json_strict(original_head)
    cases = {}
    p = next(i for i in sorted(decoded) if decoded[i].paths)
    parcel = bytearray(decoded[p].raw)
    s10 = unpack_from("<H",parcel,40)[0]
    first_delta = s10+unpack_from("<H",parcel,s10)[0]
    delta = unpack_from("<h",parcel,first_delta)[0]
    pack_into("<h",parcel,first_delta,delta+1 if delta<32767 else delta-1)
    cases["rehashed_valid_s10_internal_geometry_edit"] = (
        transform(source,valid_blob,descriptors,p,parcel), "actual S10 vertex or native chord model differs")

    p = next(p for p,page in sorted(decoded.items()) if len(set(page.street.values()))>=2)
    page = decoded[p]
    parcel = bytearray(page.raw)
    s7 = unpack_from("<H", parcel,28)[0]
    a,b = 0,next(i for i,r in enumerate(page.street.values()) if r!=next(iter(page.street.values())))
    before = unpack_from("<I",parcel,s7+7*a+3)[0]
    after = unpack_from("<I",parcel,s7+7*b+3)[0]
    pack_into("<I",parcel,s7+7*a+3,after)
    pack_into("<I",parcel,s7+7*b+3,before)
    cases["rehashed_valid_s7_index_set_wrong_edge_owner"] = (
        transform(source,valid_blob,descriptors,p,parcel), "lost donor S5 word, S7 RD, or edge descriptor")

    p = next(p for p,page in sorted(decoded.items()) if any(len(v)==2 for v in page.arms.values()))
    page = decoded[p]
    parcel = bytearray(page.raw)
    node = next(n for n,v in page.arms.items() if len(v)==2)
    k = unpack_from("<H",parcel,16)[0] + 10*node
    b = parcel[k]
    parcel[k] = (b&15) | ((b&16)<<1) | ((b&32)>>1)
    parcel[k+2:k+4],parcel[k+4:k+6] = parcel[k+4:k+6],parcel[k+2:k+4]
    cases["rehashed_valid_s4_slots_swapped_with_side_bits"] = (
        transform(source,valid_blob,descriptors,p,parcel), "native S4 incidence order/side changed")

    cases["exact_previous_mp0_with_new_crosswalk"] = (source.donor, "stale/mixed revision")
    rejects = {}
    with tempfile.TemporaryDirectory(prefix="omega010-s10-negatives-") as tmp:
        run = Path(tmp)
        for name,(wrong,expected) in cases.items():
            target = run/(name+".NON_DRIVABLE")
            modified = dict(head_record,mp0_sha256=digest(wrong))
            fake_atoms = canonical(modified)+sep+body
            fake_claim = dict(original_claim,mp0_sha256=digest(wrong),atom_bindings_sha256=digest(fake_atoms))
            publish(target,{OUTPUT:wrong,ATOMS:fake_atoms,MANIFEST:canonical(fake_claim)+b"\n"})
            try:
                independent(source,target)
            except ValueError as e:
                if expected not in str(e):
                    raise RuntimeError(f"{name}: wrong negative path: {e}") from e
                rejects[name] = str(e)
            else:
                raise RuntimeError(f"{name}: independent readback accepted a fault")
    return {"release":"NO_GO","positive_mp0_sha256":reference["mp0_sha256"],
            "the_injected_controls_were_disposable_local_files":True,
            "rewrote_bytes_and_recomputed_manifest_hashes_in_all_controls":True,
            "negative_controls":rejects}


def main():
    p = arguments(__doc__)
    a = p.parse_args()
    try:
        source = source_inputs(a.repo,a.exact_h26,a.archive,a.modules,a.candidate)
        print(canonical(run(source,a.output)).decode())
    except (OSError,ValueError,IndexError,KeyError) as e:
        p.exit(2,f"BLOCKED: {e}\n")


if __name__=="__main__":
    main()
