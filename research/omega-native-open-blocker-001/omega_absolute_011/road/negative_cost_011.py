#!/usr/bin/env python3
"""Real detached negative fixtures; never edit the valid or previous graph."""
import argparse
from pathlib import Path
import tempfile

from cost_conservative_011 import (
    ATOMS, MANIFEST, SHAPE, STRICT, binding_header, canon, hs, independent,
    load_inputs, need,
)

LEGACY_GEOMETRIC_MP0="b8746350761463d7892da5d7945e10cbc1738bb4f03a7bc5def061f7fe861a9c"


def rejected(action,exact):
    try:
        action()
    except ValueError as e:
        need(str(e)==exact,"wrong negative rejected (path did not reach tested invariant)")
        return True
    raise ValueError("negative accepted unexpectedly")


def run(a):
    source,common,writer,reader,_turn,policy=load_inputs(a)
    result,*_=independent(source,common,reader,policy,"generic-four",a.output)
    b=source.wire.json_strict((a.output/MANIFEST).read_bytes())
    old_stat,old=writer.compose(source)
    blob=old[common.OUTPUT]
    need(hs(blob)==old_stat["mp0_sha256"]==LEGACY_GEOMETRIC_MP0,
         "did not reproduce exact independent previous geometry")
    new_init=canon(binding_header(source,"generic-four",blob))+b"\n"
    witness=new_init+old[common.ATOMS].split(b"\n",1)[1]
    wrong={**b,"mp0_sha256":hs(blob),"atom_bindings_sha256":hs(witness)}
    with tempfile.TemporaryDirectory(dir=a.output.parent,prefix=".omega011-neg-") as temp:
        t=Path(temp)
        fake=t/"Geometric.NON_DRIVABLE"
        writer.publish(fake,{SHAPE:blob,ATOMS:witness,MANIFEST:canon(wrong)+b"\n"})
        real_cost_rejected=rejected(
            lambda:independent(source,common,reader,policy,"generic-four",fake),
            "non-additive generic stock cost")
        shape=(a.output/SHAPE).read_bytes()
        actual=(a.output/ATOMS).read_bytes()
        need(hs(shape)==result["mp0_sha256"] and hs(actual)==result["atom_bindings_sha256"],
             "control changed")
        stale=t/"Stale.NON_DRIVABLE"
        # Even with actual old graph/new table hash values recomputed, the
        # physical-binding statement must match the binary graph of this run.
        wrong={**b,"mp0_sha256":hs(blob),"atom_bindings_sha256":hs(actual)}
        writer.publish(stale,{SHAPE:blob,ATOMS:actual,MANIFEST:canon(wrong)+b"\n"})
        stale_rejected=rejected(
            lambda:independent(source,common,reader,policy,"generic-four",stale),
            "stale 011 physical atom binding")
        strict=t/"Pretend-Strict.NON_DRIVABLE"
        w=canon(binding_header(source,"strict",shape))+b"\n"+actual.split(b"\n",1)[1]
        wrong={**b,"mp0_sha256":hs(shape),"atom_bindings_sha256":hs(w),
               "profile":"strict","result_binary_name":STRICT}
        writer.publish(strict,{STRICT:shape,ATOMS:w,MANIFEST:canon(wrong)+b"\n"})
        strict_rejected=rejected(
            lambda:independent(source,common,reader,policy,"strict",strict),
            "strict profile must retain original MF005 bytes")
    return {"release":"NO_GO","actual_legacy_geometry_sha256":LEGACY_GEOMETRIC_MP0,
            "legacy_exact_geometry_relabel_with_updated_hashes_rejected_for_generic_cost":real_cost_rejected,
            "genuine_old_mp0_and_new_atom_keys_even_with_rehashed_manifest_rejected":stale_rejected,
            "genuine_compacted_binary_with_rehashed_strict_binding_rejected":strict_rejected,
            "negative_files_removed":True,"no_firmware_or_media_written":True}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("repo","repo-009","exact-h26","archive","modules","candidate","output"):
        p.add_argument("--"+name,type=Path,required=name!="candidate")
    a=p.parse_args()
    try:
        print(canon(run(a)).decode())
    except (OSError,ValueError,KeyError,IndexError) as e:
        p.exit(2,f"HELD: {e}\n")


if __name__=="__main__":
    main()

