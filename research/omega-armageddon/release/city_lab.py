"""Rebuild the available city research stages, not a unified native image."""
import argparse
from hashlib import file_digest
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT=Path(__file__).resolve().parents[1]
FIXTURE_MP0='baf288f76fb7bdcd5da2cd74ac018c1786261e8414c75b3e00301d7a04e2e688'
CANONICAL_CTY='99719c98ab982b13aa3bb7ebf1d12a5edde04413828303e33cd22193c88eda07'


def digest(path):
    with path.open('rb') as f:
        return file_digest(f,'sha256').hexdigest()


def proven(script,*args):
    out=subprocess.check_output([sys.executable,'-I','-S','-B',str(ROOT/script),*map(str,args)],
                                timeout=300)
    return json.loads(out)


def compile_available(source,boundary,mp0,graph_receipt,crosswalk,metric_pins,cty):
    inputs=(source,boundary,mp0,graph_receipt,crosswalk,metric_pins,cty)
    start=[digest(p) for p in inputs]
    if start[2]!=FIXTURE_MP0 or start[6]!=CANONICAL_CTY:
        raise ValueError('not reviewed city-lab input profiles')
    with TemporaryDirectory(prefix='ncdr-city-stages-') as work:
        work=Path(work)
        counts={}
        for script,args,name in (
            ('fea/city.py',(source,mp0,graph_receipt),'roads.NON_DRIVABLE.fealab'),
            ('pdx/kharkiv_subset.py',(source,boundary,cty),'poi.NON_DRIVABLE.pdxlab')):
            outputs=[work/(x+name) for x in ('a-','b-')]
            first,second=(proven(script,*args,o) for o in outputs)
            reread=proven(script,*args,outputs[0],'--verify')
            if first!=second or first!=reread or digest(outputs[0])!=digest(outputs[1]):
                raise ValueError('stage build or independent read-back mismatch: '+script)
            counts[script]=first
        metric=proven('transport_source/metric_ledger.py',source,mp0,crosswalk,metric_pins)
    if [digest(p) for p in inputs]!=start:
        raise ValueError('city inputs changed during rebuild')
    if (metric['source_edges']!=counts['fea/city.py']['keyed_road_paths']
            or metric['inputs']['source']!=counts['pdx/kharkiv_subset.py']['source_sha256']):
        raise ValueError('source profile mismatch')
    return dict(stages=counts,source_metrics=metric,compile_count_each=2,
                same_city_revision=False,native_accepted=False,release='NO_GO',
                scope='RETAINED_LAB_FEA_AND_EXACT_947B_CTY_PDX_SUBSET_SEPARATE_REVISIONS')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('source','boundary','mp0','graph_receipt','crosswalk','metric_pins','cty'):
        p.add_argument(k,type=Path)
    a=p.parse_args()
    print(json.dumps(compile_available(*vars(a).values()),sort_keys=True,indent=2))
