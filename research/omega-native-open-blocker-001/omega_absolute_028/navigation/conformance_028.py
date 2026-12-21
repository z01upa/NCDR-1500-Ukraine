"""Check physical FEA twins, two independent city domains, camera/layer operations and separated holds."""
from viewer_028 import View,Provider,baseline,need,digest
from pathlib import Path
import argparse,hashlib,json,io
def run(repo,editions,out):
    receipts=[];first=None
    for ordinal,(path,pin) in enumerate(editions):
        with baseline(repo).Bundle(repo,path,pin) as b:
            v=View(Provider(b));n=v.search('KHARKIV','KOSMICHNA');need(n==1,'no exact historical KOSMICHNA witness');frames={}
            for k in ('focus','+','rotate','right','roads','labels'):
                if k!='focus':v.command(k)
                im,m=v.render();frames[k]=m
                if k=='focus' and ordinal==0:
                    with Path(out).open('xb') as f:im.save(f,'PNG')
            need(len({m['pixel_sha256'] for m in frames.values()})==6 and frames['roads']['strokes']==0 and frames['labels']['labels']==0,'no camera/layer response')
            need(first is None or frames==first,'twins differ after render');first=frames
            a=v.search('PISOCHYN','');need(a>0 and all(v.city_names[row['cty']]=='PISOCHYN' for row in v.focus),'city domain leakage')
            menu={v.city_names[r['cty']] for r in v.labels.values()}
            need(menu=={'PISOCHYN','KHARKIV'},'incorrect city domains')
            need(v.search('NO_SUCH_DOMAIN','KOSMICHNA')==0 and not v.focus,'stale search')
            receipts.append(dict(edition_pin=pin,mp0=v.meta['mp0_sha256'],fea=v.meta['fea_sha256'],rd=v.meta['rd_sha256'],search_manifest=v.meta['search_manifest_sha256'],
                frames=frames,city_prefix_result_count=a,city_domains=sorted(menu),physical_road_occurrences=v.meta['physical_s5_occurrences'],physical_named_anchors=len(v.labels)))
    return dict(schema='omega028/physical-viewport-conformance/1',source='actual independently opened provider members',twins=receipts,
        physical_display_test=False,tk_mapped=False,tk_limitation='No DISPLAY; private virtual Xorg could not create a local display socket. Pillow frames and camera/layer/search handlers only.',
        native_atlas=False,native_route=False)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('repo');p.add_argument('a');p.add_argument('apin');p.add_argument('b');p.add_argument('bpin');p.add_argument('png');q=p.parse_args()
    print(json.dumps(run(q.repo,[(q.a,q.apin),(q.b,q.bpin)],q.png),indent=2,sort_keys=True))
