#!/usr/bin/env python3
"""Aggregate eight complete fixed-hypothesis receipts without hiding residuals."""
from pathlib import Path
import argparse
import json
from edition_metric import PINS, MODELS, GROUPS

def aggregate(folder):
    src=[]
    for vol, digest in sorted(PINS.items()):
        row=json.loads((folder/f'{vol}_metric.json').read_text())
        if row['volume']!=vol or row['iso_sha256']!=digest or row['stride']!=1 or row['tested_parcels']!=row['catalogue_parcels'] or row['release']!='NO_GO':
            raise ValueError(f'{vol}: incomplete or mixed receipt')
        src.append(row)
    if len({r['mp0_sha256'] for r in src})!=len(src):
        raise ValueError('duplicate regional MP0')
    totals={}
    for g in GROUPS:
        totals[g]={}
        for model in MODELS:
            versions=[(r['volume'],r['comparisons'][g][model]) for r in src]
            fields=('n','exact','within_one','absolute_sum','signed_sum')
            o={k:sum(m[k] for _,m in versions) for k in fields}
            if not 0<=o['exact']<=o['within_one']<=o['n']:
                raise ValueError(f'{g}/{model}: inconsistent counts')
            vol,m=max(versions,key=lambda row:row[1]['max_abs'])
            o.update(max_abs=m['max_abs'],worst={'volume':vol,**m.get('worst',{})},mismatches=o['n']-o['exact'])
            totals[g][model]=o
    base=totals['all']['q13_chord']['n']
    if base!=sum(sum(r['vertices'].values()) for r in src):
        raise ValueError('vertex census does not reconcile')
    for m in MODELS:
        if sum(totals[g][m]['n'] for g in ('straight','curved'))!=base: raise ValueError(m)
    chosen='axes_us_survey_rounded_b_chord'
    return dict(physical_records=base,parcels=sum(r['catalogue_parcels'] for r in src),chords=sum(r['chords'] for r in src),max_stored=max(r['stored_max'] for r in src),min_stored=min(r['stored_min'] for r in src),stored_zero=sum(r['stored_zero'] for r in src),stored_one=sum(r['stored_one'] for r in src),hypothesis=chosen,comparisons=totals,weighted_by_physical_records_not_distinct_roads=True,regional_overlap_not_removed=True,release='NO_GO')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('folder',type=Path)
    print(json.dumps(aggregate(p.parse_args().folder),indent=2,sort_keys=True))
