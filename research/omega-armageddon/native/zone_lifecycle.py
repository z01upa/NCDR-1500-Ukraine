"""Read-only lifecycle and ZONE evidence binding; never grants acceptance."""
from hashlib import sha256
import json
import re
import sys
from pathlib import Path

HERE=Path(__file__).resolve().parent
RESEARCH=HERE.parents[1]
sys.path[:0]=[str(HERE),str(RESEARCH/'omega-final-execution/native'),str(RESEARCH/'omega-critical-resource-closure/native')]
from lifecycle import audit,compare
from source_binding import bind
from pair import BNL_ISO,BNL_MP0

BNL_ZONE='f358dd0d4f46498eec3cafed331e861430273cfb1be906b67663f6a9421fb9de'
DISABLED='31e2dcfb83aa6cb78c8d5ecbe008d5feb2a846312312aa2822796874d699f5e2'
ROLES=('original','candidate')


def sha(blob):
    return sha256(blob).hexdigest()


def unique(pairs):
    d=dict(pairs)
    if len(d)!=len(pairs):
        raise ValueError('duplicate field')
    return d


def verify(proofs,review_bytes,review_pin):
    """Evidence from the independent review, not populated from the submitted receipt."""
    if type(review_bytes) is not bytes or sha(review_bytes)!=review_pin:
        raise ValueError('independent review hash')
    reviewed=json.loads(review_bytes,object_pairs_hook=unique)
    if (set(reviewed)!={'schema','setup_sha256','media'} or reviewed['schema']!='stock-lifecycle-evidence-v1'
            or set(reviewed['media'])!=set(proofs) or set(proofs) not in ({'original'},set(ROLES))
            or type(reviewed['setup_sha256']) is not str
            or not re.fullmatch('[0-9a-f]{64}',reviewed['setup_sha256'])):
        raise ValueError('review inventory')
    summaries,docs=[],[]
    for role in ROLES:
        if role not in proofs:
            continue
        receipt,raw,zone=proofs[role]
        m=reviewed['media'][role]
        if any(type(b) is not bytes or not b for b in (receipt,raw,zone)):
            raise ValueError('missing actual evidence bytes')
        if set(m)!={'image_sha256','mp0_sha256','zone_sha256','receipt_sha256','recording_sha256','expected_address'}:
            raise ValueError('review media inventory')
        if (any(type(v) is not str or not re.fullmatch('[a-f0-9]{64}',v)
                for k,v in m.items() if k.endswith('sha256'))
                or not (type(m['expected_address']) is str and m['expected_address'].strip())):
            raise ValueError('review media digest or address')
        if (sha(zone),sha(receipt),sha(raw))!=(m['zone_sha256'],m['receipt_sha256'],m['recording_sha256']):
            raise ValueError('unbound zone, receipt or recording')
        if sha(zone)==DISABLED:
            raise ValueError('disabled laboratory zone is not a native medium')
        media=(m['image_sha256'],m['mp0_sha256'],m['zone_sha256'])
        original=(BNL_ISO,BNL_MP0,BNL_ZONE)
        if (role=='original' and media!=original) or (role=='candidate' and any(a==b for a,b in zip(media,original))):
            raise ValueError('wrong original edition or control reuse')
        doc=json.loads(receipt,object_pairs_hook=unique)
        if (doc.get('setup_sha256')!=reviewed['setup_sha256'] or doc.get('expected_address')!=m['expected_address']
                or doc.get('mp0_sha256')!=m['mp0_sha256'] or doc.get('firmware_update') is not False):
            raise ValueError('setup, search target, graph or update status differs')
        proof=audit(doc,role,m['image_sha256'],m['recording_sha256'])
        bind(doc,raw)
        versions=[]
        for pos in (0,6):
            n=doc['events'][pos+1]['offset']
            zr=json.loads(raw[n:raw.index(b'\n',n)],object_pairs_hook=unique).get('zone_read')
            if (type(zr) is not dict or set(zr)!={'sha256','bytes','source'} or zr['sha256']!=m['zone_sha256']
                    or type(zr['bytes']) is not int or zr['bytes']!=len(zone) or zr['source']!='matched_medium'):
                raise ValueError('raw source does not record exact ZONE.CFG read')
            version=doc['events'][pos+3]
            value=version['value']
            if (type(version['provider_status']) is not int or version['provider_status']!=0
                    or type(value) not in (str,int) or not str(value).strip()):
                raise ValueError('DBVersion result lacks typed success')
            versions.append((type(value),value))
        if versions[0]!=versions[1]:
            raise ValueError('DBVersion type or value drift')
        docs.append(doc)
        summaries.append(dict(role=role,zone_reads_bound=2,bound_events=12,consistent_cycles=proof['consistent_cycles']))
    if len(docs)==2:
        compare(*docs)
    return dict(scope='ATTESTED_FILE_CONSISTENCY_ONLY',media=summaries,provenance_confirmed=False,
                native_accepted=False,release='NO_GO')
