"""Admit real A/B bundles and prove stale bindings fail, including a byte-identical FEA."""
from contextlib import ExitStack
import argparse,json
from pathlib import Path
from resource_provider_028 import Provider,baseline,need
def run(base,ra,rb,receipt_a,receipt_b):
    x,y=(json.loads(p.read_bytes()) for p in (receipt_a,receipt_b))
    with ExitStack() as st:
        av,bv=[Provider(st.enter_context(baseline(base).Bundle(base,r,o['edition_pin']))) for r,o in ((ra,x),(rb,y))]
        def failed(op,why):
            try:op()
            except (ValueError,FileNotFoundError) as exc:return {'case':why,'error':str(exc),'refused':True}
            raise AssertionError('unsafe admission: '+why)
        q=av.qualify('FEA',x['fea_sha256'])
        need(q.sha256==bv.bundle.stat('FEA')['sha256'],'expected identical FEA bytes')
        cases=[failed(lambda:bv.open_member(q),'foreign FEA token despite identical bytes'),
               failed(lambda:bv.qualify('MP0',x['mp0_sha256']),'foreign MP0 from other physical layout'),
               failed(lambda:bv.qualify('SEARCH',x['producer_search_pin']),'foreign SEARCH receipt'),
               failed(lambda:bv.qualify('FEA.INDEX',x['producer_graphics_index_pin']),'foreign FEA occurrence ledger'),
               failed(lambda:bv.qualify('RD',x['roles']['RD']['physical_sha256']),'foreign qualified RD'),
               failed(lambda:bv.bind_contract(edition_pin=x['edition_pin'],layout='b',geometry_sha256=bv.bundle.geometry_sha256,members={'FEA':q.sha256}),'wrong generation anchor, identical FEA member'),
               failed(lambda:av.open_member('W32A'),'native service is not a provided member')]
    return {'schema':'o28/provider-real-exchange/1','distinct_test_scenarios':len(cases),'cases':cases}
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for k in ('base','ra','rb','receipt_a','receipt_b'):p.add_argument(k,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),indent=2,sort_keys=True))
