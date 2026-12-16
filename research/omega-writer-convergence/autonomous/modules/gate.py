"""Exact, closed 947b transaction. No ISO or device operations."""
import argparse, ctypes, errno, json, hashlib, os, stat, tempfile, sys
from pathlib import Path

PINS={
'Map.NON_DRIVABLE.mp0lab':'947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2',
'CTY.lab':'99719c98ab982b13aa3bb7ebf1d12a5edde04413828303e33cd22193c88eda07',
'ZONE.CFG.disabled':'31e2dcfb83aa6cb78c8d5ecbe008d5feb2a846312312aa2822796874d699f5e2',
'SINGLE_REVISION.json':'61aa98d166bfbd8f2af3417f381f679dfafefd8213e8414ec63b632979110ee0',
'BOUND.json':'2bf2c30a55da555abfd7e4e28d1ac67a0df65e22ea52ff0bea6a67ce5f0b5a01',
'TOPOLOGY.json':'334806e4d4519f6481eacb270cc988eee37ae71a6405e6561d94c3209b273891'}
KEYS='MP0 RD CTY CT CL RT RL IOF IL FEA PDX ZONE.CFG'.split()
def load(root):
    if root.is_symlink() or {p.name for p in root.iterdir()}!=set(PINS):
        raise ValueError('not the exact detached transaction')
    data={}
    for name,h in PINS.items():
        with os.fdopen(os.open(root/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size>1500000:
                raise ValueError('not a bounded regular artifact')
            b=f.read(1500001)
            if hashlib.sha256(b).hexdigest()!=h:raise ValueError('digest mismatch '+name)
            data[name]=b
    return data
def receipt(data):
    m=json.loads(data['SINGLE_REVISION.json'])
    if set(m['resources'])!=set(KEYS):raise ValueError('matrix mismatch')
    missing=[k for k in KEYS if not m['resources'][k].get('artifact')]
    return dict(mp0=m['mp0_sha256'],release='NO_GO',staged=12-len(missing),
        missing=missing,native_accepted=0,mountable=False,release_allowed=False,
        blockers=['incomplete_set','registration','address_to_route','transport','display_and_voice','optical_acceptance'])
def publish_exclusive(source, dest):
    """Publish atomically without replacing even an empty directory."""
    libc = ctypes.CDLL(None, use_errno=True)
    src, dst = map(os.fsencode, (source, dest))
    try:
        if sys.platform.startswith('linux'):
            rename = libc.renameat2
            rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                               ctypes.c_char_p, ctypes.c_uint)
            rename.restype = ctypes.c_int
            rc = rename(-100, src, -100, dst, 1)  # AT_FDCWD, RENAME_NOREPLACE
        elif sys.platform == 'darwin':
            rename = libc.renamex_np
            rename.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
            rename.restype = ctypes.c_int
            rc = rename(src, dst, 4)  # RENAME_EXCL
        else:
            raise OSError(errno.ENOSYS, 'exclusive rename unavailable', str(dest))
    except AttributeError as e:
        raise OSError(errno.ENOSYS, 'exclusive rename unavailable', str(dest)) from e
    if rc:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), str(dest))

def stage(root,dest):
    data=load(root)
    if not dest.name.endswith('.LAB_ONLY') or os.path.lexists(dest):
        raise ValueError('new .LAB_ONLY target required')
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        q=Path(tmp)/'checked'
        q.mkdir()
        for k,v in data.items():(q/k).write_bytes(v)
        if load(q)!=data:raise ValueError('staging mismatch')
        publish_exclusive(q,dest)
    return receipt(load(dest))
if __name__=='__main__':
    a=argparse.ArgumentParser()
    a.add_argument('mode',choices=['verify','stage','release'])
    a.add_argument('source',type=Path)
    a.add_argument('target',nargs='?',type=Path)
    args=a.parse_args()
    if (args.mode=='stage')!=(args.target is not None):a.error('target only for stage')
    try:
        report=stage(args.source,args.target) if args.target else receipt(load(args.source))
        print(json.dumps(report,sort_keys=True,indent=2))
        sys.exit(3 if args.mode=='release' else 0)
    except (OSError,ValueError) as e:
        print('BLOCKED:',e,file=sys.stderr);sys.exit(2)
