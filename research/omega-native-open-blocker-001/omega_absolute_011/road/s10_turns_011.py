"""Rebind only verified structural OSM turn tracks to an 011 physical graph."""
from collections import Counter

from cost_conservative_011 import FLAGS, OLD_TURN, canon, hs, need


SCHEMA="omega011-structural-turn-rekey-v1"
LEDGER="TURNS-COST.NON_DRIVABLE.private.jsonl"
RECEIPT="TURN-STRUCTURE-011.json"


def reissue(args,src,reader,turn,proof,pages,geometry_view,blob):
    legacy=args.historic_turns
    need(legacy.is_file() and not legacy.is_symlink() and 0<legacy.stat().st_size<=1<<20,
         "unexpected structural witness size/type")
    raw=src.wire.regular(legacy,legacy.stat().st_size)[0]
    need(hs(raw)==OLD_TURN,"wrong exact prior turn witness")
    by_key={(r[0],src.ways[r[0]][0],r[1]):(r,copies)
            for r,copies in reader.witness_rows(src,blob,geometry_view)}
    head={"schema":SCHEMA,"source_osm_sha256":src.pins["source_h26_osm_sha256"],
          "mp0_sha256":hs(blob),"structural_prior_sha256":OLD_TURN,
          "new_binding_sha256":proof["atom_bindings_sha256"],"release":"NO_GO"}
    rows=[canon(head)+b"\n"]
    stats=Counter()
    ids=set()
    for line in raw.splitlines():
        rel,value,scope,steps=src.wire.json_strict(line)
        need(type(rel) is int and rel not in ids and 2<=len(steps)<=1024,"invalid duplicate structural track")
        ids.add(rel)
        legs=[]
        for w,v,i,sign,direction,former in steps:
            r,copies=by_key[w,v,i]
            _,_,a,b,ascending,_,_,old=r
            need(sign in (-1,1) and direction==(sign if ascending else -sign) and
                 sorted(former)==sorted(z[:2] for z in old),"old occurrence moved or inverted")
            start,last=(a,b) if sign==1 else (b,a)
            need(not legs or legs[-1][5]==start,"source track no longer contiguous")
            physical=[]
            for p,e,ch,forward,_ in copies:
                prev,=[row[1] for row in old if row[0]==p]
                need(ch==0 and e not in pages[p].paths and forward is ascending,
                     "contraction lost a protected source track leg")
                physical.append([p,e,sign if forward else -sign])
                stats["physical_step_copies"]+=1
                stats["changed_physical_step_ordinals"]+=e!=prev
            stats["steps"]+=1
            legs.append([w,v,i,sign,start,last,physical])
        matches=[]
        for past,next_ in zip(legs,legs[1:]):
            parts=turn.transition(pages,past[-1],next_[-1])
            need(parts[2][3]==255 and not parts[2][4], "original marker/mask unexpectedly changed")
            matches.append(parts)
            stats["observed_mask_ff_and_no_opposite_marker"]+=1
        rows.append(canon([rel,value,scope,legs,matches])+b"\n")
        stats["paths"]+=1
        stats["paths_with_reciprocal_copies"]+=any(len(x[-1])==2 for x in legs)
    need(tuple(stats[k] for k in ("paths","steps","physical_step_copies","observed_mask_ff_and_no_opposite_marker",
                                  "paths_with_reciprocal_copies"))==(1293,2589,2662,1296,55),
         "protected source track census mismatch")
    out=b"".join(rows)
    summary={**FLAGS,**head,"counts":dict(stats),"private_ledger_sha256":hs(out),
             "proves_only_structural_identities":True,"unresolved_access_remains_unresolved":True}
    return summary,{LEDGER:out,RECEIPT:canon(summary)+b"\n"}

