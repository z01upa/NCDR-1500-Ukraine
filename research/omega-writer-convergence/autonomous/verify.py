"""Check a frozen OMEGA structural transaction, never grant native release."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import runpy
import sys

ROOT=Path(__file__).resolve().parent
NAMES={'stage_address':'stage_address.py','gate':'gate.py','channel_audit':'channel_audit.py',
       'global_prefix':'global_prefix.py','city_ranges':'city_ranges.py',
       'address_wrappers':'address_wrappers.py','ncdr_mac.zip1':'ncdr_mac/zip1.py'}

def checked():
    m=ROOT/'modules'
    pins=json.loads((ROOT/'TOOLCHAIN.json').read_text())['modules']
    want=set(NAMES.values())
    all_paths=list(m.rglob('*'))
    observed={p.relative_to(m).as_posix() for p in all_paths if p.is_file()}
    if set(pins)!=want or observed!=want or any(p.is_symlink() for p in all_paths) or m.is_symlink():
        raise ValueError('unexpected toolchain members')
    for path,h in pins.items():
        if hashlib.sha256((m/path).read_bytes()).hexdigest()!=h:
            raise ValueError('toolchain integrity mismatch: '+path)
    sys.path.append(str(m))
    for name,path in NAMES.items():
        origin=importlib.util.find_spec(name)
        if origin is None or origin.origin is None or Path(origin.origin).resolve()!=m/path:
            raise ValueError('untrusted import origin: '+name)
    return m

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('toolchain','verify','release'))
    p.add_argument('profile',type=Path,nargs='?')
    p.add_argument('--index',type=Path)
    p.add_argument('--audit',type=Path)
    a=p.parse_args()
    if not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        p.error('use python3 -I -S -B')
    try:
        m=checked()
    except (ImportError,OSError,ValueError,KeyError) as exc:
        p.error(str(exc))
    if a.action=='toolchain':
        print(json.dumps(dict(modules=len(NAMES),status='TOOLCHAIN_ONLY',native=0)))
        return
    if not all((a.profile,a.index,a.audit)):
        p.error('profile, --index and --audit required; inputs are not shipped')
    stage=m/NAMES['stage_address']
    sys.argv=[str(stage),str(a.index.absolute()),str(a.audit.absolute()),a.action,str(a.profile.absolute())]
    runpy.run_path(str(stage),run_name='__main__')

if __name__=='__main__':
    main()
