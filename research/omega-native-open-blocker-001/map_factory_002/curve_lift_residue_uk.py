#!/usr/bin/env python3
"""Verify the two UK one-word residuals without changing the original."""
import argparse
import json
from pathlib import Path
from random import Random
from curve_quant_bounds import disk, need, pointwise_metric
from curve_lift_feasibility import M, states

def run(iso, base, reader):
    vol,n,paging=disk(iso,base,reader)
    need(vol=="CD_7188","requires the original UK-Ireland")
    pair=[(4621,50),(9293,45)]
    a,b=[next(x for x in paging(p) if x[0]==i) for p,i in pair]
    need(a[4]==b[4] and a[1]^b[1]==0x3000 and a[2]==b[2] and a[3]==b[3],
         "control forms differ")
    row=a
    choices=states(row[4],M)
    best={row[4][0]:(0,(row[4][0],))}
    for step in choices[1:]:
        best={y:min((v+pointwise_metric((x,y),"integer_mid"),path+(y,))
                         for x,(v,path) in best.items()) for y in step}
    k,q=best[row[4][-1]]
    needed=row[3]
    need(k==284182 and needed==284183,"unexpected numerical control")
    rng=Random(7188)
    for i in range(1000):
        t=tuple((x+rng.choice((-.4,-.2,0,.2,.4)), y+rng.choice((-.4,-.2,0,.2,.4))) for x,y in q)
        if all(tuple(map(round,x))==y for x,y in zip(t,q)) and pointwise_metric(t,"integer_mid")==needed:
            return dict(edition=vol,physical_witnesses=pair,same_ordered_decoded_geometry=True,
                        complementary_locality=True,matching_opaque=True,old_stored=needed,
                        raw_polyline_candidate=pointwise_metric(row[4],"integer_mid"),
                        shortest_bounded_lift=k, perturbation_probe_ordinal=i,
                        rounded_lift_vertices_preserved=True, new_word_after_perturbation=needed,
                        chosen_using_known_oem_word=True, author_formula_proved=False,release="NO_GO")
    raise ValueError("no evidence for this targeted perturbation")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("iso","base","reader"):p.add_argument(x,type=Path)
    a=p.parse_args()
    print(json.dumps(run(**vars(a)),sort_keys=True,indent=2))

