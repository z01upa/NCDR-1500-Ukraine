"""Replay frozen QEMU hardware contracts using authored guests only. JSON on stdout."""
from __future__ import annotations
import argparse, hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path

def digest(path):
    with path.open('rb') as stream: return hashlib.file_digest(stream,'sha256').hexdigest()

def replay(base, work, r19, r20):
    p=base/'research/omega-native-open-blocker-001'
    env=dict(os.environ,LC_ALL='C',PYTHONDONTWRITEBYTECODE='1', LD_LIBRARY_PATH=str(work/'sysroot/usr/lib/x86_64-linux-gnu'))
    def run(script, *args):
        result=subprocess.run([sys.executable,'-B',script,*args],env=env,check=True,stdout=subprocess.PIPE,timeout=240)
        return json.loads(result.stdout)
    a,b=work/'qemu-stock',work/'qemu-ptea-arrays'
    bc=run(p/'omega_absolute_022/platform/board_flatview_022.py',a,b)
    sm=run(p/'omega_absolute_022/platform/sm501_prelaunch_022.py',a,b)
    tmu=run(p/'omega_absolute_020/platform/irq_ab_020.py','--repo',r19,'--tools',work/'sysroot/usr/bin','--data',work/'qemu-11.1.4/pc-bios','--stock',a,'--patched',b,'--qtest')
    args=(p/'omega_absolute_021/platform/check_021.py','--work',work,'--base19',r19,'--base20',r20)
    cycle=run(*args)
    if cycle != run(*args): raise ValueError('independent authored guest results differ')
    if cycle['prefix']!={}: raise ValueError('unexpected OEM component invocation')
    # Use the frozen authored R2D IDE fixture, not the version validator for the
    # two historical distro binaries. We compare observations against the old receipt.
    orig=p/'omega_absolute_017/platform'
    sys.path.insert(0, str(orig))
    import r2d_cf_irq_017 as ide
    sys.path.pop(0)
    expected=json.loads((orig/'R2D-CF-IRQ-017.json').read_text())['common_observations']
    optical={}
    with tempfile.TemporaryDirectory() as tmp:
        tmp=Path(tmp)
        code=ide.build(work/'sysroot',tmp,env)
        for q in [a,b]:
            cases={}
            for row in ide.CASES:
                name, selector, present, _, _=row
                d=tmp/(q.name+'-'+name);d.mkdir()
                reset,mapping,raw,payload,tag=ide.trace(q,work/'sysroot','sh7751r',selector,present,code,d,env)
                if reset!=0: raise ValueError('unexpected authored reset PC')
                record=ide.check_trial(raw,payload,row)
                record.update(observed_words=raw,authored_code_sha256=tag)
                if record!=expected[name]: raise ValueError('R2D IDE mismatch: '+name)
                cases[name]=record
            optical[q.name]=cases
    return dict(schema='omega025.authored.r2d.replay.1', firmware_used=False,
        actual_oem_accesses=0, native_boot_run=False, source_repo='z01upa/NCDR-1500-Ukraine',
        tmu=tmu,mmu=cycle,flatview=bc,sm501=sm,ide_identify_no_media=optical)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('base','work','r19','r20'): parser.add_argument(key,type=lambda s:Path(s).resolve(strict=True))
    a=parser.parse_args(); print(json.dumps(replay(a.base,a.work,a.r19,a.r20),sort_keys=True,indent=2))
