"""Execute the real structural v2 verifier from explicit trusted checkouts."""
import argparse
import importlib.util
import runpy
import sys
from pathlib import Path

def main():
    p=argparse.ArgumentParser(description=__doc__)
    keys=('stage','gate','channel','prefix','ranges','zip1','wrappers','index','audit','profile')
    for key in keys:
        p.add_argument(key,type=Path)
    p.add_argument('--release',action='store_true')
    a=p.parse_args()
    if not sys.flags.isolated or not sys.flags.no_site:
        p.error('use python -I -S -B')
    try:
        paths={k:getattr(a,k).resolve(strict=True) for k in keys}
        expected={n:paths[k] for n,k in (
            ('gate','gate'),('channel_audit','channel'),('global_prefix','prefix'),
            ('city_ranges','ranges'),('ncdr_mac.zip1','zip1'),('address_wrappers','wrappers'))}
        sys.path.extend(dict.fromkeys(str(f.parent.parent if n=='ncdr_mac.zip1' else f.parent)
                                     for n,f in expected.items()))
        for name,file in expected.items():
            spec=importlib.util.find_spec(name)
            if not spec or not spec.origin or Path(spec.origin).resolve()!=file:
                p.error('missing or shadowed dependency: '+name)
    except (ImportError,OSError) as exc:
        p.error(str(exc))
    sys.argv=[str(paths['stage']),str(paths['index']),str(paths['audit']),
              'release' if a.release else 'verify',str(paths['profile'])]
    runpy.run_path(str(paths['stage']),run_name='__main__')

if __name__=='__main__':
    main()
