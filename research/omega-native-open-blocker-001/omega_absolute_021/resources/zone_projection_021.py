"""Ordinary selector/transport matrix for read-only, held evidence.

No CFG generation, target file names, identifiers, launch or live acceptance
inference. Disabling release is not a claim about a license or security check.
"""
from importlib import import_module
import json
from pathlib import Path

from resource_factory_021 import HOLD, TREE, sha, require

PINS = {
  "genesis_001/NATIVE-ZONE-MODES.json":"b4f6abde6a4aefdbcd8c85241c492ede672191318e15b031e944d6c06d1985bf",
  "map_factory_004/NATIVE-ZONE-COHERENCE.json":"c7195fec4de8a6523d84670bc7890cceba22003fbf5db93c925e6a5433500ad5",
  "h12_factory/ABC-STATIC.json":"88276616556d9b28b6fdf2cc46e18eba38c8ba0f47779623d8e43c862150e4fd",
  "ZONE-CATALOG.json":"16314d79617fd20ecb4e31fab9e5010c74c81f6e9d4a95d6256f7a051f79a55c",
}


def historical(base):
    """Join historical ordinary controls; not a fresh scan of the eight editions."""
    vals={}
    for path,pin in PINS.items():
        raw=(Path(base)/TREE/path).read_bytes()
        require(sha(raw)==pin,"different pinned ordinary selector observation")
        vals[path]=json.loads(raw)
    gen,coh,abc,cat=(vals[p] for p in PINS)
    defaults=gen["stock_default_modes"]
    rows={}
    for i,e in sorted(coh["witnesses"].items()):
        modes=e["original_explicit_projection"]["effective_modes"]
        changed=sorted(k for k in modes if modes[k]!=defaults[k])
        require(defaults.keys()==modes.keys() and e["original_explicit_projection"]["store_count"]==10 and
                changed==e["paths_missing_using_original_defaults"] and e["effective_paths_available"]==10
                and cat["results"]["CD_"+i]["scope"]=="REGIONAL","unmatched historical mode witness")
        rows[i]=dict(selector_differences=changed,post_read_stores=10,exact_zone_sha256=e["original_zone_sha256"],
                     original_prefix_extent=e["original_explicit_projection"]["consumed_extent"])
    require(len(rows)==coh["source_control_count"]==cat["regional_matches"]==8 and
            coh["provider_opened"] is False and coh["actual_readfile_calls_in_slice"]==0,
            "prior observation has different acceptance scope")
    require(abc["selectors"]["0"]=={"mode":4,"extension":"abc"} and
            any(row["selector"]==0 for row in abc["opens"]),"unconfirmed ordinary ABC wired consumer")
    mode_values=[e["original_explicit_projection"]["effective_modes"] for e in coh["witnesses"].values()]
    require(all(x==mode_values[0] for x in mode_values),"ordinary observed mode set is not uniform")
    return dict(original_modes=mode_values[0],cold_defaults=defaults,control_receipts=rows,
                original_default_drop_in_disproved_by_offline_path_join=True,
                service_disc_not_regional_acceptance=cat["results"]["CD_7190"]["scope"]!="REGIONAL",
                abc_separate_lookup_role=True,
                stock_scope="historical isolated post-read mode store control, no read/open events")


def projection(wires, history):
    """Account for actual emitted bytes under known historical ordinary modes."""
    mode=history["original_modes"]
    defaults=history["cold_defaults"]
    avail={}
    for k in sorted(mode):
        if k not in wires:
            avail[k]={"held":True,"observed_mode":mode[k],"cold_default_mode":defaults[k]}
        else:
            raw=wires[k]
            require(type(raw) is bytes and len(raw)>=24,"malformed held resource bytes")
            transport=1 if raw.startswith(b"zip\x01") else 4
            avail[k]=dict(held=False,physical_transport="ZIP1" if transport==1 else "DIRECT",
                          observed_mode=mode[k],cold_default_mode=defaults[k],
                          original_shape_agrees=mode[k]==transport,cold_default_shape_agrees=defaults[k]==transport)
    return dict(schema="omega021-ordinary-zone-dependency-projection-v1",status=HOLD,
                projected_roles=avail,held_projected_roles=[k for k in avail if avail[k]["held"]],
                original_shapes_agree=sum(a.get("original_shape_agrees",False) for a in avail.values()),
                cold_default_shape_mismatches=[k for k,a in avail.items() if a.get("cold_default_shape_agrees") is False],
                excluded_from_selector_vector=["MP0","FEA","TYP","ZONE.CFG"],
                abc_is_not_zone_cfg=True,zone_cfg_emitted=False,entered_factory=False,
                provider_opened=False,author_zone_necessity_not_proven=True,
                next_evidence=["live paired ordinary CFG-open/missing-file trace on an authorized original",
                   "same-session selected role open/read proof from real data provider",
                   "separate supported author configuration and ABC writer contract"])
