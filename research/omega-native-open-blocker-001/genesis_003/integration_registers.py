"""Independent QEMU SH-4 on-chip I/O controls; no stock firmware or board overrides."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import resource
import signal
import struct
import subprocess
import tempfile
import time

CASES = (
    ('mmucr_long_read', '0xff000010', 'read32', None, (0,0)),
    ('bcr1_write_8_9_readback', '0xff800000', 'write32/read32', None, (8,9)),
    ('ptea_long_write', '0xff000034', 'write32', None, (0,0)),
    ('ptea_long_read_fresh', '0xff000034', 'read32', r'long read to (?:SH7750_)?PTEA(?:_A7)? \(0x0*1f000034\) not supported', None),
    ('ptea_long_read_after_write', '0xff000034', 'write32/read32', r'long read to (?:SH7750_)?PTEA(?:_A7)? \(0x0*1f000034\) not supported', None),
    ('wtcsr_keyed_word_write', '0xffc0000c', 'write16', r'word write to (?:SH7750_)?WTCSR(?:_A7)? \(0x0*1fc0000c\) not supported', None),
    ('wtcnt_keyed_word_write', '0xffc00008', 'write16', r'word write to (?:SH7750_)?WTCNT(?:_A7)? \(0x0*1fc00008\) not supported', None),
    ('wcr2_long_read', '0xff80000c', 'read32', r'long read to (?:SH7750_)?WCR2(?:_A7)? \(0x0*1f80000c\) ignored', (0,0)),
)
BEGIN, END = 0x534e4742, 0x454e4f44
FIXTURE=Path(__file__).with_name('integration_register_probe.S')
G2=Path(__file__).resolve().parents[1]/'genesis_002'/'emulation.py'
G2_PIN='7e0dd5f65e8572e1a9ff1f3c50f39ae4386e27c4afe449a39f16103b35ce4191'


def need(ok,msg):
    if not ok:
        raise ValueError(msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def qmp_factory(path):
    # QMP helper inherited from GENESIS 002, not a SYSTEM/KERNEL emulation.
    need(sha(path.read_bytes()) == G2_PIN,'unexpected GENESIS 002 helper bytes')
    s=importlib.util.spec_from_file_location('g2_qmp',path)
    m=importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m.QMP


def nocore():
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))


def one(args,QMP,i,case):
    label, addr, operation, expect_err, pair=case
    with tempfile.TemporaryDirectory(prefix='r2d-g3-authored-registers-') as td:
        tmp=Path(td)
        o,elf,body,pflash,log,ram,trace=[tmp/n for n in ('p.o','p.elf','p.bin','flash','err','ram','trace')]
        b=args.binutils_prefix
        for cmd in ([b+'as','-little','--isa=sh4','--defsym',f'CASE={i}',str(FIXTURE),'-o',str(o)],
                    [b+'ld','-EL','-Ttext=0xa0000000','--entry=_start',str(o),'-o',str(elf)],
                    [b+'objcopy','-O','binary','-j','.text',str(elf),str(body)]):
            subprocess.run(cmd,check=True)
        b=body.read_bytes()
        pflash.write_bytes(b.ljust(16*1024*1024,b'\xff'))
        cmd=[args.qemu,'-M','r2d','-display','none','-serial','none','-nic','none',
             '-monitor','none','-nodefaults','-S','-qmp','stdio','-d','in_asm','-D',str(trace),
             '-drive',f'if=pflash,index=0,format=raw,readonly=on,file={pflash}']
        if args.qemu_data:
            cmd+=['-L',str(args.qemu_data)]
        with log.open('wb') as f:
            p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                               stderr=f,preexec_fn=nocore)
        try:
            q=QMP(p)
            pc=q.pc()
            need(pc=='0xa0000000',f'{label}: wrong reset PC {pc}')
            q.do('cont')
            if pair is None:
                # Expected failures must end this disposable process. No injected exception or result.
                end=p.wait(timeout=12)
                need(end==-signal.SIGABRT,f'{label}: not SIGABRT: {end}')
                record=None
                terminal='process_SIGABRT'
            else:
                words=None
                for k in range(200):
                    probe=struct.unpack('<4I',q.dump(0x0c003000,16,ram))
                    if probe[-1]==END:
                        words=probe
                        break
                    time.sleep(0.015)
                need(words==(BEGIN,*pair,END),f'{label}: wrong scratch receipt {words}')
                q.do('stop')
                record={'begin':f'{words[0]:08x}','register_value_0':words[1],
                        'register_value_1':words[2],'end':f'{words[3]:08x}'}
                terminal='guest_end_marker'
            stderr=log.read_text(encoding='ascii')
            matches=list(re.findall(expect_err,stderr,re.I)) if expect_err else []
            need(len(matches)==(1 if expect_err else 0),f'{label}: wrong register result: {stderr}')
            need(not stderr if not expect_err else True,f'{label}: extra stderr: {stderr}')
            return dict(case=label,scope='authored SH-4 probe, fresh QEMU R2D (no NK)',
                        reset_pc=pc,p4=addr,operation=operation,
                        terminal=terminal,device_log=matches[0] if matches else None,
                        scratch_written_by_guest=record,author_fixture_text_sha256=sha(b))
        finally:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--qemu',default='qemu-system-sh4')
    p.add_argument('--qemu-data',type=Path)
    p.add_argument('--binutils-prefix',default='sh4-linux-gnu-')
    p.add_argument('--g2-qmp',default=G2,type=Path)
    args=p.parse_args()
    version=subprocess.check_output([args.qemu,'--version'],text=True).splitlines()[0]
    need('version 10.0.13' in version,'fixture ledger pins v10.0.13; review other releases independently')
    factory=qmp_factory(args.g2_qmp)
    results=[one(args,factory,i,c) for i,c in enumerate(CASES)]
    print(json.dumps(dict(qemu=version,scope='authored register contract tests only',
                          qmp_helper_sha256=G2_PIN,results=results,live_ce=False,release='NO_GO'),
                     sort_keys=True,indent=2))


if __name__=='__main__':
    main()
