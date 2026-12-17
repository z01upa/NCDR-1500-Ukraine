"""Verify byte binding before station review; not evidence authentication."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

if __package__:
    from .station import digest, review, unique
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from station import digest, review, unique


def content(path):
    h=sha256()
    size=0
    with path.open('rb') as stream:
        for chunk in iter(lambda:stream.read(1<<20),b''):
            h.update(chunk)
            size+=len(chunk)
    return h.hexdigest(),size


def check(directory,pinned_manifest,*,observation=None):
    if not digest(pinned_manifest) or not directory.is_dir() or directory.is_symlink():
        raise ValueError('external pin and capture directory required')
    entries={p.name:p for p in directory.iterdir()}
    if any(p.is_symlink() or not p.is_file() for p in entries.values()):
        raise ValueError('only regular capture files allowed')
    manifest=entries['manifest.json'].read_bytes()
    if sha256(manifest).hexdigest()!=pinned_manifest:
        raise ValueError('manifest digest mismatch')
    m=json.loads(manifest,object_pairs_hook=unique)
    if (type(m) is not dict or set(m)!={'schema','files'}
            or m['schema']!='stock-station-captures-1' or type(m['files']) is not list):
        raise ValueError('invalid manifest')
    by_name,by_sha={},{}
    for row in m['files']:
        if type(row) is not dict or set(row)!={'name','sha256','bytes','role'}:
            raise ValueError('invalid manifest row')
        name,h,size,role=(row[k] for k in ('name','sha256','bytes','role'))
        if (type(name) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,119}',name) is None
                or name=='manifest.json' or name in by_name or not digest(h) or h in by_sha
                or type(size) is not int or size<=0 or role not in ('transcript','recording','frame')
                or (role=='transcript')!=(name=='station.json')):
            raise ValueError('invalid manifest path, role or identity')
        by_name[name],by_sha[h]=row,role
    if set(entries)!=(set(by_name)|{'manifest.json'}) or 'station.json' not in by_name:
        raise ValueError('capture file set mismatch')
    station=entries['station.json'].read_bytes()
    row=by_name['station.json']
    if (sha256(station).hexdigest(),len(station))!=(row['sha256'],row['bytes']):
        raise ValueError('transcript bytes mismatch')
    data=json.loads(station,object_pairs_hook=unique)
    summary=review(data)
    linked={row['sha256']}
    for session in data['sessions']:
        refs=[(session['recording_sha256'],'recording')]
        scans=session.get('intersections')
        if isinstance(scans,dict):
            for scan in scans.values():
                if isinstance(scan,dict) and isinstance(scan.get('pages'),list):
                    refs.extend((page.get('frame_sha256'),'frame') for page in scan['pages'] if isinstance(page,dict))
        for h,role in refs:
            if not digest(h) or by_sha.get(h)!=role or h in linked:
                raise ValueError('capture reference missing, reused or wrong kind')
            linked.add(h)
    if linked!=set(by_sha):
        raise ValueError('unreferenced capture')
    for name,row in by_name.items():
        if content(entries[name])!=(row['sha256'],row['bytes']):
            raise ValueError('capture bytes mismatch')
    if set(p.name for p in directory.iterdir())!=set(entries) or entries['manifest.json'].read_bytes()!=manifest:
        raise ValueError('capture inventory changed during verification')
    result=dict(manifest_sha256=pinned_manifest,bound_file_count=len(by_name),
                scope='FILE_BINDING_ONLY',analysis=summary,release='NO_GO')
    if observation is not None:
        result['intersection_observation']=observation(data)
    return result


if __name__=='__main__':
    try:
        _,folder,pin=sys.argv
        print(json.dumps(check(Path(folder),pin),ensure_ascii=False))
    except (ValueError,TypeError,OSError,KeyError) as exc:
        print('NO_GO:',exc,file=sys.stderr)
        sys.exit(2)
    sys.exit(3)
