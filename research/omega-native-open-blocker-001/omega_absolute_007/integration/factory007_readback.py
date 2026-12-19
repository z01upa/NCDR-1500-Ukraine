"""Independent verification of OMEGA 007 lab capsules; never imports its writer."""
from __future__ import annotations

from pathlib import Path, PurePosixPath
import stat

import factory007_contract as c
import factory007_evidence as evidence


def require_canonical(raw):
    d=c.json_strict(raw)
    c.need(c.pretty(d)==raw,"unexpected JSON encoding/whitespace")
    return d


def actual_tree(root,expected):
    m=root.lstat()
    c.need(stat.S_ISDIR(m.st_mode),"lab capsule must be a real directory")
    ids={(m.st_dev,m.st_ino)}
    dirs={str(PurePosixPath(name).parent) for name in expected}
    dirs.update(str(q) for line in tuple(dirs) for q in PurePosixPath(line).parents)
    dirs.discard(".")
    got={}
    seen_dirs=set()
    for child in root.rglob("*"):
        st=child.lstat()
        there=child.relative_to(root).as_posix()
        ident=(st.st_dev,st.st_ino)
        c.need(ident not in ids,"aliased member")
        ids.add(ident)
        if stat.S_ISDIR(st.st_mode):
            c.need(there in dirs,"extra directory in capsule")
            seen_dirs.add(there)
            continue
        c.need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and there in expected,"extra, duplicate-linked or symbolic artifact")
        got[there]=c.read(child,20*2**20)
    c.need(got.keys()==set(expected) and seen_dirs==dirs,"incomplete, unsupported or unlisted file tree")
    return got,ids


def upstream_image(args,root):
    config=c.config(args.config)
    profile=config["profile"]
    previous_raw=c.read(root/c.OLD_TREE/c.OLD_REGISTRY)
    previous=require_canonical(previous_raw)
    c.need(previous["schema"]=="omega006-lab-resource-registry-v1"
           and previous["base"]==c.ANCESTORS["OMEGA005"] and previous["config"]==config
           and previous["source"]["sha256"]==config["source_sha256"]
           and previous["flags"]["release"]==c.OPEN
           and all(previous["flags"][k] is False for k in ("installable","drivable","iso_created","native_acceptance_observed"))
           and previous["rom_and_native_gate_claims"]==[],
           "prior replay not the exact offline selected 006 profile")
    roles=c.needed_roles(profile,previous)
    local=["held/"+name+".NON_DRIVABLE.lab" for name in sorted(roles)]
    local += ["receipts/OFFLINE-CHECKS.json"]
    if profile==c.FROZEN:
        local += ["receipts/DETACHED-COMPONENTS.json"]
        if config["pdx"] is not None:
            local += ["quarantine/PDX-PRIMARY.NON_DRIVABLE.bin","quarantine/PDX-ROWS.NON_DRIVABLE.bin","receipts/PDX-PRIMARY.json"]
        else:
            c.need(c.digest(previous_raw)==c.MF006_REGISTRY,"known full 006 replay is not byte identical")
    else:
        local += ["private/OSM-STRAIGHT-READBACK.NON_DRIVABLE.json"]
    expect={c.OLD_TREE+"/"+name for name in local+[c.OLD_REGISTRY]} | set(c.NAMES.values())
    artifacts, ids=actual_tree(root,expect)
    claimed=previous["artifact_inventory"]
    c.need(type(claimed) is dict and set(claimed)==set(local),"upstream inflated artifact inventory")
    for name in local:
        b=artifacts[c.OLD_TREE+"/"+name]
        c.need(c.canon(claimed[name])==c.canon(dict(file=name,bytes=len(b),sha256=c.digest(b))),
               "upstream raw artifact changed: "+name)
    return config,previous,roles,artifacts,ids


def exact_006_reader(previous, roles, check, stored):
    r=require_canonical(check)
    c.need(check==stored and r["release"]==c.OPEN and r["installable"] is False
           and r["schema"]=="omega006-independent-registry-readback-v1"
           and r["registry_sha256"]==c.digest(c.pretty(previous))
           and r["roles_checked"]==23 and r["held_binaries"]==len(roles)
           and r["two_distinct_clean_builds_byte_identical"] is False,
           "wrong or unreproducible single upstream reader receipt")
    if previous["config"]["profile"]==c.FROZEN:
        v=r["verification"]
        h=v["graph"]
        c.need((h["logical_s5"],h["physical_s5"],h["physical_s7"],h["rd_bbox_equals_s7_geometry"]) ==
               (114653,116090,44204,2976) and h["parcels"]==82
               and h["metric_words_sha256"]=="3ffed9f778a29dd540ccd6e5fb9c6e6a0046a74726de4cfa3e5fd482c0729b47"
               and v["fea"]["full_l0_join_by_undirected_shape_multiplicity"] is True
               and v["native_frame"] is False,
               "exact cross-resource graph/metric controls missing")
    else:
        c.need(r["verification"]["metric_readback"]["independent_readback"] is True
               and r["verification"]["access_direction_turns_or_native_route_certified"] is False,
               "straight curve/access/profile overclaim")


def check_budget(raw, held, choices):
    c.need(type(choices) is list and len(choices)<=20 and len(set(choices))==len(choices)
           and all(type(q) is int and 0<q<=0xFFFFFFFF for q in choices),"unexpected capacity assumptions")
    p=require_canonical(raw)
    c.keys(p,"schema release accounting_quantum_bytes known_held_payload_bytes known_held_quantized_lower_bound "
           "quantum_assumption rows capacity_scenarios including_filesystem_overhead missing_target_roles "
           "disc_layout_or_iso_generated no_sector_locations_assigned final_fit_known", "unreviewed capacity fields")
    c.need(p["schema"]==c.PLAN_SCHEMA and p["release"]==c.OPEN and p["accounting_quantum_bytes"]==c.STORAGE_QUANTUM and
           p["quantum_assumption"]=="each held artifact rounded separately; no filesystem allocation or physical geometry"
           and p["including_filesystem_overhead"] is False and p["disc_layout_or_iso_generated"] is False
           and p["final_fit_known"] is False and p["no_sector_locations_assigned"] is True,
           "media preflight cannot describe a physical/fit result")
    widths=[]
    total=0
    for name in sorted(held):
        blob=held[name]
        count, remainder=divmod(len(blob),c.STORAGE_QUANTUM)
        if remainder:
            count+=1
        total+=count
        widths.append(dict(role=name,source_sha256=c.digest(blob),bytes=len(blob),
                          rounded_accounting_quanta=count,rounding_gap_bytes=(-len(blob))%c.STORAGE_QUANTUM))
    scenarios=[]
    for n in sorted(choices):
        if n>=total:
            verdict="NO_FINAL_FIT_CLAIM_MISSING_INPUTS_OR_OVERHEAD"
        else:
            verdict="LESS_THAN_ALREADY_HELD_ROUNDED_PAYLOAD"
        scenarios.append(dict(assumed_quanta=n,assumed_bytes=n*c.STORAGE_QUANTUM,result=verdict,
                              difference_vs_held_lower_bound_quanta=n-total))
    c.need(c.canon(p["rows"])==c.canon(widths) and c.canon(p["capacity_scenarios"])==c.canon(scenarios)
           and type(p["known_held_payload_bytes"]) is int and p["known_held_payload_bytes"]==sum(map(len,held.values()))
           and type(p["known_held_quantized_lower_bound"]) is int and p["known_held_quantized_lower_bound"]==total
           and p["missing_target_roles"]==sorted(set(c.TARGETS)-set(held)),
           "wrong per-resource arithmetic, payload digest, aggregate, or assumed capacity")
    return p


def check_bound_bundle(args,root,history,independently_generated_006):
    site,previous,roles,got,ids=upstream_image(args,root)
    m=require_canonical(got[c.NAMES["bundle"]])
    c.keys(m,"schema base_commit safety profile release_scope transaction_context_sha256 source_sha256 "
           "regression_inventory_sha256 exact_006_registry target_roles_inventoried held_resource_roles "
           "missing_target_payloads native_resources_accepted_here typed_resources top_level_receipts",
           "wrong lab capsule manifest fields")
    c.need(m["schema"]==c.SCHEMA and m["base_commit"]==c.BASE and m["profile"]==site["profile"]
           and m["release_scope"]=="OFFLINE_AUTHORED_PROTOTYPE_ONLY"
           and c.canon(m["safety"])==c.canon(c.NON_RELEASE) and m["source_sha256"]==site["source_sha256"]
           and m["regression_inventory_sha256"]==c.digest(c.pretty(history))
           and all(type(m[x]) is int for x in ("held_resource_roles","missing_target_payloads",
                                               "target_roles_inventoried","native_resources_accepted_here"))
           and (m["target_roles_inventoried"],m["held_resource_roles"],m["missing_target_payloads"],
                m["native_resources_accepted_here"])==(12,len(roles),12-len(roles),0),
           "mixed origin, semantic scope, or non-release flags")
    c.need(c.canon(m["top_level_receipts"])==c.canon({k:c.ref(k,got[k]) for k in c.NAMES.values() if k!=c.NAMES["bundle"]})
           and c.canon(m["exact_006_registry"])==c.canon(c.ref(c.OLD_TREE+"/"+c.OLD_REGISTRY,got[c.OLD_TREE+"/"+c.OLD_REGISTRY]))
           and got[c.NAMES["regression"]]==c.pretty(history), "reported receipt bytes do not match exact run")
    exact_006_reader(previous,roles,independently_generated_006,got[c.NAMES["readback"]])
    e=evidence.make(previous,root/c.OLD_TREE,args.evidence)
    c.need(got[c.NAMES["evidence"]]==c.pretty(e),"wrong quarantined evidence manifest")
    data={k:got[c.OLD_TREE+"/held/"+k+".NON_DRIVABLE.lab"] for k in roles}
    preflight=check_budget(got[c.NAMES["capacity"]],data,args.capacity_quanta)

    c.need(type(m["typed_resources"]) is dict and set(m["typed_resources"])==set(c.TARGETS),"wrong 12-role inventory")
    checked={}
    for role in c.TARGETS:
        p=previous["resource_inventory"][role]
        row=m["typed_resources"][role]
        args_by_role = [k for k,x in e["legacy_receipt_inventory"].items() if x["role"]==role]
        args_by_role += [k for k,x in e["reviewed_new_observations"].items() if x["role"]==role]
        observed=[]
        for kind in args_by_role:
            observed.append(kind)
        artifact=(c.ref(c.OLD_TREE+"/held/"+role+".NON_DRIVABLE.lab",data[role]) if role in data else None)
        eligible=(artifact is not None)
        if eligible:
            which=c.STATE_HELD
        elif observed or p["state"]=="detached_primary_only_full_resource_absent":
            which=c.STATE_PARTIAL
        else:
            which=c.STATE_MISSING
        reason=(c.WHY[role] if eligible or site["profile"]==c.FROZEN else
                "no binary generated in the straight-edge control")
        required=dict(state=which,held_binary_present=eligible, native_acceptance=False,
                      artifact=artifact,upstream_inventory_id=p["lab_id"],blocked_at=reason,
                      separated_evidence=sorted(observed),historical_acceptance_gates=c.ACCEPT_BY_ROLE[role])
        checked[role]=required
        c.need(c.canon({k:v for k,v in row.items() if k!="record_sha256"})==c.canon(required),
               "wrong eligibility, link, status, or per-role artifact: "+role)
    context = c.digest(c.canon([c.BASE,previous["build_context_sha256"],c.digest(c.pretty(e)),
                                preflight["capacity_scenarios"],checked]))
    c.need(m["transaction_context_sha256"]==context,"wrong transaction context")
    for role,row in checked.items():
        require=c.digest(c.canon([context,role,row["state"],row["artifact"],row["separated_evidence"]]))
        c.need(m["typed_resources"][role]["record_sha256"]==require,"mixed digest binding: "+role)

    return dict(schema="omega007-independent-capsule-audit-v1",release=c.OPEN,base_commit=c.BASE,
                profile=site["profile"],ledger_sha256=c.digest(got[c.NAMES["bundle"]]),
                exact_006_registry_sha256=c.digest(c.pretty(previous)),
                known_held_payload_bytes=preflight["known_held_payload_bytes"],
                known_held_quantized_lower_bound=preflight["known_held_quantized_lower_bound"],
                roles_reconciled=len(checked),held_binaries=len(data),native_resources_accepted_here=0,
                capsule_artifacts_checked=len(got),both_output_trees_compared=False,
                independent_reader_imported_writer=False,native_acceptance_claim=False,iso_created=False), got, ids


def verify(args):
    c.need(args.output.name.endswith(".NON_DRIVABLE") and
           (args.second is None or args.second.name.endswith(".NON_DRIVABLE")),
           "readback requires clearly named laboratory capsule directories")
    hist=c.frozen_scope(args.repo)
    cfg=c.config(args.config)
    switches=c.cli_args(args,cfg["profile"])
    prior=c.invoke(args.repo,"registry_readback.py",switches+["--output",str((args.output/c.OLD_TREE).absolute())])
    read,files,ids=check_bound_bundle(args,args.output,hist,prior)
    if args.second is not None:
        # Validate both complete byte trees (including all held resources), not
        # just the two outer hashes; count shared inode as non-independent.
        other,other_ids=actual_tree(args.second,set(files))
        c.need(other==files and not ids&other_ids,"not two unaliased byte-identical capsules")
        read["both_output_trees_compared"]=True
    return read
