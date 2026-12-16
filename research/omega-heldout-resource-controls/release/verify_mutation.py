"""Isolated check of existing v2 verifier against a one-bit RD data change."""
import argparse
import json
import runpy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
RUNNER = '''import runpy,sys
entry,*deps=sys.argv[1:sys.argv.index("--")]
sys.path[0:0]=deps
sys.argv=[entry]+sys.argv[sys.argv.index("--")+1:]
runpy.run_path(entry,run_name="__main__")
'''
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('verifier','index','reference','profile'):
        p.add_argument(k,type=Path)
    p.add_argument('--dependency',action='append',default=[],type=Path)
    a=p.parse_args()
    def run(mode,root):
        argv=[sys.executable,'-I','-B','-c',RUNNER,str(a.verifier.resolve()),
              str(a.verifier.resolve().parent),*(str(x.resolve()) for x in a.dependency),
              '--',str(a.index.resolve()),str(a.reference.resolve()),mode,str(root.resolve())]
        return subprocess.run(argv,capture_output=True,text=True,check=False)
    ok=run('verify',a.profile)
    if ok.returncode!=0:raise ValueError(ok.stderr.strip())
    release=run('release',a.profile)
    reported=json.loads(ok.stdout)
    if release.returncode!=3 or reported['release']!='NO_GO' or reported['native_accepted']!=0:
        raise ValueError('release gate mismatch')
    with tempfile.TemporaryDirectory() as d:
        copy=Path(d)/a.profile.name
        shutil.copytree(a.profile,copy)
        rd=copy/'Address.NON_DRIVABLE.rdlab'
        blob=bytearray(rd.read_bytes())
        blob[102]^=1
        rd.write_bytes(blob)
        bad=run('verify',copy)
    why=bad.stderr.strip()
    if bad.returncode!=2 or 'structural address proof or bytes mismatch' not in why:
        raise ValueError('unexpected negative result: '+why)
    print(json.dumps(dict(scope='PINNED_STRUCTURAL_PROFILE_NOT_SOURCE_RECOMPILE',
                          verify_status=ok.returncode,release_status=release.returncode,
                          altered_rd_byte=102,altered_bit=0,negative_status=bad.returncode,
                          negative_message=why,native=0),indent=2))
if __name__=='__main__':main()
