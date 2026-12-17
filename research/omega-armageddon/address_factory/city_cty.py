"""Build and independently verify a fresh lab city identity, not native registration."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import pack_into, unpack_from

BOUNDARY='10125bd52bf074965229170f1cd999a1987aa02410cd3855bc1a43bf9887e2b8'
LABEL=b'KHARKIV'
RESOURCE_BYTES=94+178


def verify_city_record(raw):
    if (len(raw)!=RESOURCE_BYTES or raw[:8]!=b'SIEMENS\0' or any(raw[8:84])
            or unpack_from('<HII',raw,84)!=(3,1,RESOURCE_BYTES)):
        raise ValueError('outside narrow logical CTY lab profile')
    record=raw[94:]
    if (record[34:70].split(b'\0',1)[0]!=LABEL
            or any(record[:34]+record[34+len(LABEL):])):
        raise ValueError('unexpected CTY record or invented metadata')
    return sha256(record).hexdigest()


def verify_inputs(source,boundary,mp0,graph_receipt,pins):
    items=dict(source=source,boundary=boundary,mp0=mp0,receipt=graph_receipt)
    actual={k:sha256(v).hexdigest() for k,v in items.items()}
    if pins!=actual or actual['boundary']!=BOUNDARY:
        raise ValueError('independent snapshot pins differ')
    boundary_json=json.loads(boundary)
    features=boundary_json['features']
    fields=features[0]['properties'] if len(features)==1 else {}
    if ((fields.get('relation'),fields.get('version'))!=(3154746,'82')
            or features[0]['geometry']['type']!='Polygon'):
        raise ValueError('not reviewed Kharkiv boundary')
    receipt=json.loads(graph_receipt)
    if (receipt['artifact']['sha256']!=actual['mp0']
            or receipt['source']['source_sha256']!=actual['source']
            or receipt.get('profile')!='LAB_COINCIDENT_KEYS_GEOMETRY_ONLY'
            or receipt.get('release')!='NO_GO' or receipt.get('drivable') is not False
            or receipt.get('city_profile_947b') is not False
            or not mp0.startswith(b'(*$SIEMENS&^)NO_GO')):
        raise ValueError('must use detached laboratory graph revision')
    return actual


def build_city_cty(source,boundary,mp0,graph_receipt,*,pins,raw=None):
    actual=verify_inputs(source,boundary,mp0,graph_receipt,pins)
    if raw is None:
        out=bytearray(RESOURCE_BYTES)
        out[:8]=b'SIEMENS\0'
        pack_into('<HII',out,84,3,1,RESOURCE_BYTES)
        out[128:128+len(LABEL)]=LABEL
        raw=bytes(out)
    record_pin=verify_city_record(raw)
    return raw,dict(cty_sha256=sha256(raw).hexdigest(),cty_record_sha256=record_pin,
                    cty_ordinal=0,label=LABEL.decode(),source_sha256=actual['source'],
                    boundary_sha256=actual['boundary'],mp0_sha256=actual['mp0'],
                    graph_receipt_sha256=actual['receipt'],scope='AUTHOR_LOGICAL_CTY_LABEL_ONLY',
                    unknown_fields='ZEROS_FOR_LAB_LAYOUT_NOT_INTERPRETED',
                    city_search_accepted=False,native_accepted=False,release='NO_GO')


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for key in ('source','boundary','mp0','graph_receipt','reviewed_pins','output'):
        cli.add_argument(key,type=Path)
    cli.add_argument('--verify',action='store_true')
    a=cli.parse_args()
    if not a.output.name.endswith('.NON_DRIVABLE.ctylogical'):
        cli.error('output must have .NON_DRIVABLE.ctylogical suffix')
    raw,proof=build_city_cty(*(p.read_bytes() for p in (a.source,a.boundary,a.mp0,a.graph_receipt)),
                             pins=json.loads(a.reviewed_pins.read_bytes()),
                             raw=a.output.read_bytes() if a.verify else None)
    if not a.verify:
        with a.output.open('xb') as f:
            f.write(raw)
    print(json.dumps(proof,sort_keys=True))
