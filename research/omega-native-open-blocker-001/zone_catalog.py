"""Replay dated ZONE catalog hypothesis against hashes; no OEM output or candidate writer."""
import argparse
import hashlib
import json
import re
from pathlib import Path, PurePosixPath

REGIONAL=set('7178 7182 7183 7184 7185 7186 7187 7188'.split())
ALL=REGIONAL | {'7190'}
PATTERN=re.compile(rb'([a-z]{1,4})( = [!-~]+ [0-9]{4} )([0-9]{4})([0-9]{4})( [0-9]{50})(?:\r\n|\n)?')

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def unique_keys(pairs):
    data=dict(pairs)
    if len(data)!=len(pairs):raise ValueError('duplicate JSON field')
    return data

def replay(manifest,baseline,direct=None):
    direct={} if direct is None else direct
    rows=manifest['discs']
    if len(rows)!=len(ALL) or {r['disc'] for r in rows}!={'CD_'+x for x in ALL}:
        raise ValueError('wrong disc catalog')
    match=PATTERN.fullmatch(baseline)
    if not match:raise ValueError('wrong baseline grammar')
    output={}
    for row in sorted(rows,key=lambda r:r['disc']):
        label=row['disc']
        db=[i for i in row['inventory'] if PurePosixPath(i['path']).parent==PurePosixPath('DB')]
        zone,=[i for i in db if i['path']=='DB/ZONE.CFG']
        abc,=[i for i in db if i['path'].endswith('.ABC')]
        stem=PurePosixPath(abc['path']).stem
        if not re.fullmatch('[A-Z]{1,4}',stem) or type(zone['bytes']) is not int or not re.fullmatch('[a-f0-9]{64}',zone['sha256']):
            raise ValueError('invalid catalog witness')
        stem=stem.lower().encode('ascii')
        pin=(zone['bytes'],zone['sha256'])
        if label=='CD_7184' and ((len(baseline),sha(baseline))!=pin or stem!=match[1]):
            raise ValueError('baseline does not match BeNeLux catalog witness')
        if label in direct and (len(direct[label]),sha(direct[label]))!=pin:
            raise ValueError('direct sample does not match catalog witness')
        core=stem+match[2]+match[3]+label[-4:].encode('ascii')+match[5]
        endings=[name for ending,name in [(b'', 'none'),(b'\r\n','CRLF'),(b'\n','LF')]
                 if (len(core)+len(ending),sha(core+ending))==pin]
        output[label]=dict(matches=len(endings),line_ending=endings[0] if len(endings)==1 else None,
                           witness_sha256=pin[1],bytes=pin[0],
                           direct_bytes_checked=label in direct or label=='CD_7184',
                           scope='OFFLINE_MIXED_DISC' if label=='CD_7190' else 'REGIONAL')
    if set(direct)-set(output):raise ValueError('unknown direct disc')
    return dict(scope='OFFLINE_CATALOG_SHAPE_ONLY',results=output,
                matches=sum(v['matches']==1 for v in output.values()),
                regional_matches=sum(v['matches']==1 and v['scope']=='REGIONAL' for v in output.values()),
                shared_tail_sha256=sha(match[5][1:]),native_registration=None,provider_dbversion=None,release='NO_GO')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('manifest',type=Path);p.add_argument('benelux_zone',type=Path)
    p.add_argument('--direct',action='append',default=[],nargs=2,metavar=('DISC','ZONE'))
    a=p.parse_args()
    if len(a.direct)!=len(dict(a.direct)):p.error('duplicate --direct')
    result=replay(json.loads(a.manifest.read_text(),object_pairs_hook=unique_keys),
                  a.benelux_zone.read_bytes(),{disc:Path(path).read_bytes() for disc,path in a.direct})
    print(json.dumps(result,indent=2,sort_keys=True))
    raise SystemExit(0 if result['matches']==len(ALL) else 2)
