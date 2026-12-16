"""Exercise the portable v2 verifier with local, never shipped inputs."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('profile','index','audit'):p.add_argument(k,type=Path)
    a=p.parse_args()
    with TemporaryDirectory() as d:
        t=Path(d)
        kit=t/'kit'
        kit.mkdir()
        for name in ('verify.py','TOOLCHAIN.json'):shutil.copy2(Path(__file__).with_name(name),kit/name)
        shutil.copytree(Path(__file__).with_name('modules'),kit/'modules')
        profile=t/a.profile.name
        shutil.copytree(a.profile,profile)
        def run(action,rc,why=None):
            cmd=[sys.executable,'-I','-S','-B',str(kit/'verify.py'),action]
            if action!='toolchain':
                cmd.extend([str(profile),'--index',str(a.index.resolve()),'--audit',str(a.audit.resolve())])
            proc=subprocess.run(cmd,cwd=t,env={'PYTHONPATH':'/nonexistent','PATH':os.defpath},text=True,capture_output=True)
            if proc.returncode!=rc or (why and why not in proc.stderr):
                raise ValueError(f'{action}: {proc.returncode}: {proc.stderr}')
            return json.loads(proc.stdout) if rc in (0,3) else rc
        toolchain=run('toolchain',0)
        initial=run('verify',0)
        release=run('release',3)
        if initial!=release or initial['native_accepted']!=0 or initial['release']!='NO_GO':
            raise ValueError('unsafe release or inconsistent profile')
        rd=profile/'Address.NON_DRIVABLE.rdlab'
        old=rd.read_bytes()
        p=bytearray(old);p[102]^=1
        rd.write_bytes(p)
        run('verify',2,'structural address proof or bytes mismatch')
        rd.write_bytes(old)
        receipt=profile/'RECEIPT.json'
        old=receipt.read_text()
        bad_type,n=re.subn(r'("native_accepted"\s*:\s*)0\b',r'\g<1>false',old)
        if n!=1:raise ValueError('fixture missing integer 0')
        receipt.write_text(bad_type)
        run('verify',2,'noncanonical or mismatched package receipt')
        bad_dup,n=re.subn(r'("release"\s*:\s*"NO_GO")',r'"release": "GO", \g<1>',old)
        if n!=1:raise ValueError('fixture missing NO_GO')
        receipt.write_text(bad_dup)
        run('verify',2,'noncanonical or mismatched package receipt')
        receipt.write_text(old)
        if initial!=run('verify',0):raise ValueError('non-repeatable verification')
        gate=kit/'modules/gate.py'
        gate.write_bytes(gate.read_bytes()+b'\n')
        run('toolchain',2,'toolchain integrity mismatch')
    print(json.dumps(dict(clean_room=True,stdlib_only=True,toolchain_modules=toolchain['modules'],
                          pass_intact=0,release=3,rd_one_bit=2,boolean_receipt=2,duplicate_receipt=2,
                          modified_toolchain=2,structural=initial['structural_resource_types'],native=0,status='NO_GO'),indent=2))

if __name__=='__main__':
    main()
