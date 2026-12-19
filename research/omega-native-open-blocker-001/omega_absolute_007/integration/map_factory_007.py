#!/usr/bin/env python3
"""Build or independently read back a non-drivable OMEGA 007 capsule; no mastering."""
from __future__ import annotations

from argparse import ArgumentParser
import ctypes
import os
from pathlib import Path
from shutil import rmtree
from subprocess import TimeoutExpired
import sys
from tempfile import mkdtemp

import factory007_contract as c
import factory007_evidence as evidence


def capacity_values(args):
    q=args.capacity_quanta
    c.need(len(q)<=20 and len(q)==len(set(q)) and all(type(x) is int and 0 < x <= 0xFFFFFFFF for x in q),
           "capacity: provide up to 20 distinct positive integer quanta")
    return sorted(q)


def map_states(registry, held, detached):
    profile=registry["config"]["profile"]
    out={}
    for name in c.TARGETS:
        upstream=registry["resource_inventory"][name]
        approved=[]
        if name=="PDX" and profile==c.FROZEN:
            approved=[k for k in detached["legacy_receipt_inventory"] if k.startswith("pdx-")]
        if name=="FEA" and profile==c.FROZEN:
            approved=[k for k in detached["legacy_receipt_inventory"] if k.startswith("fea-")]
        if name=="MP0" and profile==c.FROZEN:
            approved=["road-ir"]
        approved += [k for k,x in detached["reviewed_new_observations"].items() if x["role"]==name]
        artifact=None
        if name in held:
            r,=upstream["artifacts"]
            c.need(r["file"]=="held/"+name+".NON_DRIVABLE.lab","unexpected held namespace")
            artifact=dict(path=c.OLD_TREE+"/"+r["file"],bytes=r["bytes"],sha256=r["sha256"])
        if artifact is not None:
            state=c.STATE_HELD
        elif approved or upstream["state"] == "detached_primary_only_full_resource_absent":
            state=c.STATE_PARTIAL
        else:
            state=c.STATE_MISSING
        no_artifact_reason=("no binary generated in the straight-edge control"
                            if profile==c.STRAIGHT and artifact is None else c.WHY[name])
        out[name]=dict(state=state,held_binary_present=artifact is not None,native_acceptance=False,
                       artifact=artifact,upstream_inventory_id=upstream["lab_id"],blocked_at=no_artifact_reason,
                       separated_evidence=sorted(approved),historical_acceptance_gates=c.ACCEPT_BY_ROLE[name])
    return out


def layout(states, capacity):
    rows=[]
    for role,row in sorted(states.items()):
        f=row["artifact"]
        if f is None:
            continue
        n=f["bytes"]
        q=(n+c.STORAGE_QUANTUM-1)//c.STORAGE_QUANTUM
        rows.append(dict(role=role,source_sha256=f["sha256"],bytes=n,
                         rounded_accounting_quanta=q,rounding_gap_bytes=q*c.STORAGE_QUANTUM-n))
    raw=sum(x["bytes"] for x in rows)
    minimum=sum(x["rounded_accounting_quanta"] for x in rows)
    scenarios=[dict(assumed_quanta=q, assumed_bytes=q*c.STORAGE_QUANTUM,
                    difference_vs_held_lower_bound_quanta=q-minimum,
                    result=("LESS_THAN_ALREADY_HELD_ROUNDED_PAYLOAD" if q<minimum
                            else "NO_FINAL_FIT_CLAIM_MISSING_INPUTS_OR_OVERHEAD"))
               for q in capacity]
    return dict(schema=c.PLAN_SCHEMA,release=c.OPEN,accounting_quantum_bytes=c.STORAGE_QUANTUM,
                known_held_payload_bytes=raw,known_held_quantized_lower_bound=minimum,
                quantum_assumption="each held artifact rounded separately; no filesystem allocation or physical geometry",
                rows=rows,capacity_scenarios=scenarios,including_filesystem_overhead=False,
                missing_target_roles=[k for k,v in sorted(states.items()) if v["artifact"] is None],
                disc_layout_or_iso_generated=False,no_sector_locations_assigned=True,final_fit_known=False)


def context_id(registry, state, extras, capacity):
    return c.digest(c.canon([c.BASE,registry["build_context_sha256"],c.digest(c.pretty(extras)),
                             capacity,state]))


def create_manifest(frozen, registry_raw, checks, extras, capacity_doc, states):
    registry = c.json_strict(registry_raw)
    profile = registry["config"]["profile"]
    inner_refs = {
        c.NAMES["regression"]:c.pretty(frozen), c.NAMES["readback"]:checks,
        c.NAMES["evidence"]:c.pretty(extras), c.NAMES["capacity"]:c.pretty(capacity_doc)
    }
    context = context_id(registry,states,extras,capacity_doc["capacity_scenarios"])
    typed={}
    for role,row in states.items():
        key=c.digest(c.canon([context,role,row["state"],row["artifact"],row["separated_evidence"]]))
        typed[role]=dict(row,record_sha256=key)
    n=sum(r["artifact"] is not None for r in typed.values())
    return dict(schema=c.SCHEMA,base_commit=c.BASE,safety=c.NON_RELEASE,profile=profile,
                release_scope="OFFLINE_AUTHORED_PROTOTYPE_ONLY",
                transaction_context_sha256=context,source_sha256=registry["source"]["sha256"],
                regression_inventory_sha256=c.digest(c.pretty(frozen)),
                exact_006_registry=c.ref(c.OLD_TREE+"/"+c.OLD_REGISTRY,registry_raw),
                target_roles_inventoried=12,held_resource_roles=n,missing_target_payloads=len(c.TARGETS)-n,
                native_resources_accepted_here=0,typed_resources=typed,
                top_level_receipts={p:c.ref(p,b) for p,b in sorted(inner_refs.items())}), inner_refs


def directories_sync(path):
    if os.name=="posix":
        fd=os.open(path,os.O_RDONLY|getattr(os,"O_DIRECTORY",0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _exclusive_rename(old,new):
    if os.name=="nt":
        os.rename(old,new)
        return
    lib=ctypes.CDLL(None,use_errno=True)
    a,b=os.fsencode(old),os.fsencode(new)
    if sys.platform.startswith("linux") and hasattr(lib,"renameat2"):
        op=lib.renameat2
        op.argtypes=(ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint)
        op.restype=ctypes.c_int
        r=op(-100,a,-100,b,1)
    elif sys.platform=="darwin" and hasattr(lib,"renamex_np"):
        op=lib.renamex_np
        op.argtypes=(ctypes.c_char_p,ctypes.c_char_p,ctypes.c_uint)
        op.restype=ctypes.c_int
        r=op(a,b,4)
    else:
        raise OSError("no supported no-replace atomic output operation")
    if r!=0:
        n=ctypes.get_errno()
        raise OSError(n,os.strerror(n),new.name)


def build(args):
    from factory007_readback import check_bound_bundle
    config=c.config(args.config)
    profile=config["profile"]
    capacities=capacity_values(args)
    prior=c.frozen_scope(args.repo)
    switches=c.cli_args(args,profile)
    target=args.output
    if target is not None:
        c.need(target.name.endswith(".NON_DRIVABLE") and target.parent.is_dir() and not target.parent.is_symlink()
               and not os.path.lexists(target),"need fresh .NON_DRIVABLE output below an existing parent")
    work=Path(mkdtemp(prefix=".omega007-factory-",dir=target.parent if target else None))
    try:
        nested=work/c.OLD_TREE
        made=c.invoke(args.repo,"map_factory_006.py",switches+["--output",str(nested.absolute())])
        registry=c.read(nested/c.OLD_REGISTRY)
        c.need(registry==made,"006 stock lab run and file receipt differ")
        report=c.invoke(args.repo,"registry_readback.py",switches+["--output",str(nested.absolute())])
        upstream=c.json_strict(registry)
        observed=evidence.make(upstream,nested,args.evidence)
        stages=map_states(upstream,c.needed_roles(profile,upstream),observed)
        estimate=layout(stages,capacities)
        manifest,docs=create_manifest(prior,registry,report,observed,estimate,stages)
        docs[c.NAMES["bundle"]]=c.pretty(manifest)
        for label,raw in sorted(docs.items()):
            fd=os.open(work/label,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,"wb") as out:
                c.need(out.write(raw)==len(raw),"short manifest write")
                out.flush()
                os.fsync(out.fileno())
            c.need(c.read(work/label)==raw,"receipt staging drift")
        check_bound_bundle(args,work,prior,report)
        directories_sync(work)
        if target is not None:
            _exclusive_rename(work,target)
            directories_sync(target.parent)
        return manifest
    finally:
        if work.exists():
            rmtree(work)


def parse():
    a=ArgumentParser(description=__doc__)
    command=a.add_subparsers(dest="action",required=True)
    for op in ("build","verify"):
        p=command.add_parser(op)
        for flag in ("repo","config","mf002-zip","h26-zip","osm","pdx-rows","output"):
            p.add_argument("--"+flag,type=Path,required=flag in ("repo","config") or flag=="output" and op=="verify")
        p.add_argument("--capacity-quanta",type=int,action="append",default=[],
                       help="hypothetical lab budget in 2048-byte quanta; no media geometry inferred")
        p.add_argument("--evidence",action="append",default=[],metavar="KIND=JSON",
                       help="explicit reviewed lane receipt (metadata only, never an active resource)")
        if op=="verify":
            p.add_argument("--second",type=Path,help="compare a separate clean generation byte for byte")
    return a,a.parse_args()


def main():
    from factory007_readback import verify
    a,args=parse()
    try:
        sys.stdout.buffer.write(c.pretty(build(args) if args.action=="build" else verify(args)))
    except (ValueError,OSError,KeyError,TypeError,TimeoutExpired) as exc:
        a.exit(2,"BLOCKED (NO_GO): "+str(exc)+"\n")


if __name__=="__main__":
    main()
