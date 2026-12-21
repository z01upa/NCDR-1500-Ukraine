"""Build *local* viewer configuration from already-accepted receipts. Does not promote generations."""
import argparse,json
from pathlib import Path
from view_027 import digest,require
def config(repo,view,wire,lookup,view_receipt,join_receipt,civic,mp0,s7,s7_pin):
    r=json.loads(Path(view_receipt).read_bytes());j=json.loads(Path(join_receipt).read_bytes());m=json.loads((Path(mp0)/'BUILD.json').read_bytes());s=json.loads((Path(s7)/'S7-EDITION.json').read_bytes())
    require(r['members']['FEA.CELLS']['sha256']==j['wire_sha256'] and r['geometry_sha256']==j['source_geometry_sha256']==m['geometry_sha256'],'mixed graphic generation')
    def pair(p,pin,manifest=None):
        require(digest(Path(p)/manifest if manifest else p)==pin,'unverified '+str(p));return [str(Path(p).resolve()),pin]
    return dict(repo=str(Path(repo).resolve()),view=pair(view,r['members']['FEA.VIEW']['sha256']),wire=pair(wire,j['wire_sha256']),lookup=pair(lookup,j['private_lookup_sha256']),
                civic=pair(civic,s['civic_manifest_sha256'],'MANIFEST.json'),mp0=pair(mp0,j['fields'][m['layout']]['build_sha256'],'BUILD.json'),s7=pair(s7,s7_pin,'S7-EDITION.json'))
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for k in ('repo','view','wire','lookup','view_receipt','join_receipt','civic','mp0','s7','s7_pin'):p.add_argument(k)
    print(json.dumps(config(**vars(p.parse_args())),sort_keys=True))
