import argparse,hashlib,json
from pathlib import Path

def sha(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('missing or nonregular input')
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

def verify(lane,source,geometry,geo_receipt,metric,receipt):
    pins=json.loads(Path(__file__).with_name('PINS.json').read_text())[lane]
    actual=[sha(p) for p in (source,geometry,geo_receipt,metric,receipt)]
    if actual!=pins:
        raise ValueError('missing, changed, or mixed-edition input')
    r=json.loads(receipt.read_text())
    a=r['audit']
    if (r['inputs']['source_sha256'],r['geometry_sha256'],r['geometry_receipt_sha256'],a['output_sha256'])!=tuple(actual[:4]) or a['input_sha256']!=actual[1]:
        raise ValueError('audit lineage mismatch')
    if (a['parcels'],a['bytes'])!=(int(lane),metric.stat().st_size) or type(a['total_unique_source_mm']) is not int or a['total_unique_source_mm']<=0:
        raise ValueError('size, partition or physical source measurement mismatch')
    if r['release']!='NO_GO' or any(x is not False for x in (a['native_route'],r['navigation_ready'],a['traffic_rules_encoded'])):
        raise ValueError('unsupported release claim')
    return {'release':'NO_GO','metric_receipt':'MATCH','blocks':int(lane),'source_mm':a['total_unique_source_mm'],'hashes':actual}

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('lane',choices=['70','98'])
    for arg in ('source','geometry','geo_receipt','metric','receipt'):p.add_argument(arg,type=Path)
    args=p.parse_args()
    try: print(json.dumps(verify(**vars(args)),sort_keys=True))
    except (ValueError,OSError,KeyError,TypeError) as exc:print(json.dumps({'release':'NO_GO','metric_receipt':'REJECT','reason':str(exc)}))
    raise SystemExit(2)
