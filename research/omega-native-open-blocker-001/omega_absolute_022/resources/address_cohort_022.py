"""Atomic conservative screening of multiple private real-source packets.
No GIS output. Canonical names are used only within externally defined domains.
"""
from collections import Counter
import json, unicodedata
from address_source_022 import assess_packet, pairs, hx, need, HOLD

def _ident(x):
    need(type(x) is str and 0<len(x)<=160 and not any(unicodedata.category(c).startswith("C") for c in x),"missing or invalid domain key")
    key=unicodedata.normalize("NFC"," ".join(x.split()).casefold())
    need(bool(key),"empty identity")
    return key

def screen_cohort(entries, *, authority_domains,as_of,mp0_bytes,edition_sha256,read_edges):
    """Each entry is (documents,pins), as in assess_packet, for the same MP0.
    authority_domains maps previously *verified* civic authorities to one stable
    jurisdiction. It cannot be derived from labels, shape or the packet itself.
    Sources with different identities should already use stable street/locality
    IDs rather than assuming same-looking display names mean the same street.
    A bad civic source with no reliable key blocks the whole cohort. A scoped
    failed competitor blocks that same identified civic key.
    Public counts only; preserves suffix, no address, permits or files emitted.
    """
    need(type(entries) in (list,tuple) and len(entries)<=256,"private review batch bound")
    counts=Counter();groups={}
    unscoped=0
    for item in entries:
        try:
            docs,pins=item
            p=pins["civic"]; raw=docs["civic"]
            need(type(raw) is bytes and 0<len(raw)<=65536 and hx(raw)==p["sha256"],"unbound civic source")
            c=json.loads(raw,object_pairs_hook=pairs)
            need(c["authority"]==p["authority"] and c["record_id"]==p["record_id"] and c["role"]=="civic","civic origin mismatch")
            a=c["evidence"]
            ident=tuple(_ident(x) for x in (authority_domains[p["authority"]],a["locality"],a["street"],a["house"]))
        except (ValueError,KeyError,TypeError):
            unscoped+=1
            continue
        result=assess_packet(docs,pins=pins,as_of=as_of,mp0_bytes=mp0_bytes,edition_sha256=edition_sha256,read_edges=read_edges)
        groups.setdefault(ident,[]).append(result["source_candidate"])
    eligible=0
    for rows in groups.values():
        if len(rows)>1:counts["MULTIPLE_PACKETS_FOR_SAME_CIVIC_ID"]+=len(rows)
        elif not rows[0]:counts["INSUFFICIENT_SCOPED_PACKET"]+=1
        else:eligible+=1
    if unscoped:
        counts["UNSCOPED_CIVIC_ORIGIN"]+=unscoped
        counts["HELD_DUE_TO_UNSCOPED_COMPETITOR"]+=eligible
        eligible=0
    return {"schema":"omega022-address-cohort-v1","status":HOLD,"scope":"private evidence screening only",
            "inputs":len(entries),"candidate_keys":eligible,"held_entries":len(entries)-eligible,
            "reasons":{k:v for k,v in sorted(counts.items()) if v},
            "real_s8_emitted":0,"driving_allowed":False}
