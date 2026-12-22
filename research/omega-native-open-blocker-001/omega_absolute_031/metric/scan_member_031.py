"""Qualify a private ordinary MP0 from the pinned repository receipt, then scan it."""
import fcntl
import argparse, hashlib, json, os, subprocess, tempfile
from pathlib import Path

def scan(root, member, label, reader, private):
    if label not in ('EUZ','CD_7178','CD_7182','CD_7183','CD_7184','CD_7185','CD_7186','CD_7187','CD_7188'):
        raise ValueError('not a licensed cartographic edition in the qualified set')
    ref=({'mp0_sha256':'73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e'} if label=='EUZ' else json.loads((root/'research/omega-native-open-blocker-001/map_factory_001'/('original_'+label.lower()+'.json')).read_text()))
    with member.open('rb') as f: actual=hashlib.file_digest(f,'sha256').hexdigest()
    if actual!=ref['mp0_sha256']:raise ValueError('wrong ordinary map member')
    private.mkdir(mode=0o700,parents=True,exist_ok=True)
    lock=(private/(label+'.lock')).open('a');fcntl.flock(lock,fcntl.LOCK_EX)
    if (private/(label+'.pin')).is_file() and (private/(label+'.pin')).read_text().strip()==actual and all((private/(label+ext)).is_file() for ext in ('.counts','.private')):return
    with tempfile.TemporaryDirectory(dir=private) as t:
        sample=Path(t)/'samples';summary=Path(t)/'summary'
        with summary.open('w') as out:subprocess.run([str(reader),str(member),str(sample)],stdout=out,check=True)
        os.replace(sample,private/(label+'.private'));os.replace(summary,private/(label+'.counts'))
        (private/(label+'.pin')).write_text(actual+'\n')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('member',type=Path);p.add_argument('label');p.add_argument('reader',type=Path);p.add_argument('private',type=Path);a=p.parse_args()
    scan(a.base,a.member,a.label,a.reader.resolve(),a.private)
