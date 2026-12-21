"""Use the genuine host offline adapter to open/reopen and decode an authored diagnostic PNG."""
import argparse,hashlib,io,json,sys
from pathlib import Path
from PIL import Image
def read_frame(provider,key,report):
    if provider.kind!='authored-lab' or report['native_atlas'] is not False or report['road_permissions_granted']!=0:raise ValueError('not an authored diagnostic receipt')
    info=provider.files[key]
    if not (0<info[1]<=32<<20) or info[2]!=report['png_sha256']:raise ValueError('frame size or digest mismatch')
    with provider.open(key) as first,provider.open(key) as second:
        data=io.BytesIO()
        while first.tell()<first.size:
            b=first.read(min(65536,first.size-first.tell()))
            if not b or b!=second.read(len(b)):raise ValueError('short or inconsistent reads')
            data.write(b)
        if first.read(1) or second.read(1):raise ValueError('EOF mismatch')
        data.seek(0)
        with Image.open(data) as im:
            if im.format!='PNG' or im.mode!='RGB' or im.size!=(report['width'],report['height']) or im.info.get('Usage')!='LAB / NON_DRIVABLE' or im.info.get('Source SHA256')!=report['source_sha256'] or im.info.get('Geometry SHA256')!=report['geometry_sha256'] or hashlib.sha256(im.tobytes()).hexdigest()!=report['rgb_sha256']:raise ValueError('decoded pixels or edition mismatch')
    return dict(edition=provider.edition,provider_kind=provider.kind,native=False,opens=2,png_sha256=info[2],rgb_sha256=report['rgb_sha256'],width=report['width'],height=report['height'],release='BLOCKER 001 / NO_GO')
def main():
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'provider'))
    from offline_provider import Provider
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('root');p.add_argument('manifest');p.add_argument('key');p.add_argument('report');p.add_argument('--pin',required=True);a=p.parse_args()
    with Provider(a.root,a.manifest,a.pin) as v:r=read_frame(v,a.key,json.loads(Path(a.report).read_text(encoding='utf8')))
    print(json.dumps(r,sort_keys=True))
if __name__=='__main__':main()
