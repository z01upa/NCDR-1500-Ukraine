"""Re-stage the actual seven-source host handoff in two fresh roots (not native builds)."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def run(base):
    lane=base/'research/omega-native-open-blocker-001/omega_absolute_025/provider'
    src=lane/'EXTERNAL-LAB-PACKAGE'; pins={'prepare.py':'8bf4bc8e56543d28479a209ad3562aa6ffff4816742efbf1b312d09929657444',
        'SOURCES.json':'0dad2b111a1b77f560c9445a800927131efaf18743bd8a937d092b302fbb7537'}
    if any(sha(src/name)!=digest for name,digest in pins.items()):raise ValueError('O25 handoff recipe or input list mismatch')
    expected={row['name']:row['sha256'] for row in json.loads((src/'SOURCES.json').read_bytes())['inputs']}
    if len(expected)!=7:raise ValueError('missing pinned source')
    with tempfile.TemporaryDirectory() as private:
        staged=[]
        for tag in ('FIRST','SECOND'):
            out=Path(private)/tag
            result=subprocess.run([sys.executable,'-B',str(src/'prepare.py'),'--base',str(base),str(out)],
                                  check=True,capture_output=True,text=True)
            report=json.loads(result.stdout)
            observed={p.name:sha(p) for p in out.iterdir()}
            if observed!=expected or report['compiled'] or report['genuine_sdk']:raise ValueError('unexpected source staging result')
            staged.append(observed)
        if staged[0]!=staged[1]:raise ValueError('source generations differ')
    return {'schema':'ncdr.026.authorized-lab-preflight/1','scope':'source preparation only','pinned_sources':expected,'recipe_pins':pins,
            'source_stages':2,'translation_units':4,'reproducible_inputs':True,'qualified_target_builds':0,'qualified_target_sessions':0,
            'obtained_siemens_export_sdk':False,'exact_target_abi':'NOT_VERIFIED','native_rom_handles':0,'native_rom_bytes':0,
            'filesys':'NOT_OBSERVED','W32A':'NOT_OBSERVED','CDFS':'NOT_OBSERVED','Data_Manager':'NOT_OBSERVED','new_native_gates':[],
            'release':'BLOCKER 001 / NO_GO','status':'BLOCKED_EXTERNAL',
            'missing':['licensed Siemens CE 2.12 SH4 SDK or authorized target-equivalence documentation for the exact OS/board revision',
                       'entitled compiler/linker + actual headers, CRT, and import libraries for this export',
                       'authorized ordinary native system and externally witnessed provider session'],
            'staging_is_not_sdk_or_ide':True,'request_sent':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--base',required=True,type=Path)
    print(json.dumps(run(p.parse_args().base.resolve()),sort_keys=True,indent=2))
