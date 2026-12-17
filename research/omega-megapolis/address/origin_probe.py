"""Aggregate exact-name source relation scopes. No native address mapping."""
from collections import Counter
def examine(groups,rels,nm,witness,label):
    out=Counter()
    for k,variants in groups.items():
        if witness(k,variants,rels,nm,label)[0]:continue
        out['unresolved']+=1
        accepted={}
        for n,ways in variants.items():
            touching=[r for r in rels if ways & r['street']]
            if len(touching)!=1:continue
            r,=touching
            names={r.get('name'),r.get('name_uk')}-{None,''}
            if r['street']!=ways or names!={n} or not r['houses']:continue
            accepted[n]=r
        if accepted:
            out['groups_with_some_exact_name_origin_scope']+=1
            out['exact_name_origin_scopes']+=len(accepted)
        if len(accepted)==len(variants):
            out['groups_all_names_origin_scoped']+=1
            sets=[r['houses'] for r in accepted.values()]
            if sum(map(len,sets))==len(set.union(*sets)):
                out['groups_all_origin_house_members_disjoint']+=1
    return dict(out)
