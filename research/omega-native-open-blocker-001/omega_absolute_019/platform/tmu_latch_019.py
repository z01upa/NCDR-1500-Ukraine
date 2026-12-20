"""Test SH4 R2D TMU0 documented UNF vs UNIE, using authored register traffic only.

No OEM image. Use a local QEMU with the qtest accelerator. Output pin delivery
is not measured by this register-only probe.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

BASE=0x1fd80000
EXPECTED = (0x000, 0x100, 0x120, 0x100, 0x120, 0x020, 0x020)
OLD_SOURCE_PREDICTION = (0x000, 0x000, 0x020, 0x000, 0x020, 0x020, 0x020)
NAMES = ('before_underflow_masked','after_underflow_masked','enable_preserve',
         'disable_preserve','reenable_preserve','clear_unf','write_one_does_not_set')

def run(q):
    def tcr(value):
        q.write('w', BASE+0x10,value)
    def read():
        return q.read('w', BASE+0x10)&0x120
    q.write('b',BASE+4,0)
    tcr(0x20)
    q.write('l',BASE+8,59)
    q.write('l',BASE+12,59)
    q.write('b',BASE+4,1)
    q.step(20_000)
    q.write('b',BASE+4,0)
    positive=read()
    if positive != 0x120:
        raise ValueError(f'enabled underflow positive control failed: {positive:#x}')
    tcr(0x100)
    disable_after_enabled_overflow=read()
    tcr(0x120)
    reenable_after_enabled_overflow=read()
    tcr(0)
    q.write('l',BASE+8,59)
    q.write('l',BASE+12,59)
    before=read()
    q.write('b',BASE+4,1)
    q.step(20_000)  # exceeds the 60-count period at 60 MHz / 4
    q.write('b',BASE+4,0)  # prevent future expiry, don't clear pending
    after=read()
    others=[]
    for value in (0x120,0x100,0x120,0x020,0x120):
        tcr(value)
        others.append(read())
    return (positive,disable_after_enabled_overflow,reenable_after_enabled_overflow), (before, after, *others)

def load(path):
    spec = importlib.util.spec_from_file_location('clock_018', path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('qemu',type=Path)
    parser.add_argument('--data-dir',type=Path,required=True)
    parser.add_argument('--host-transport',type=Path,required=True)
    parser.add_argument('--require-contract',action='store_true')
    a=parser.parse_args()
    transport=load(a.host_transport)
    cmd=[str(a.qemu.resolve()),'-M','r2d','-cpu','sh7751r','-L',str(a.data_dir.resolve()),
        '-nodefaults','-nic','none','-display','none','-monitor','none','-serial','none',
        '-accel','qtest','-qtest','stdio','-qtest-log','/dev/null']
    qemu=a.qemu.resolve()
    version=subprocess.check_output([qemu, "--version"], text=True, timeout=5).splitlines()[0]
    with TemporaryDirectory() as tmp:
        with transport.qmachine(cmd,Path(tmp),os.environ.copy()) as q:
            positive,seen=run(q)
    result=dict(scope='AUTHORED_QEMU_REGISTER_CONTRACT_NOT_OEM', version=version,
        binary_sha256=hashlib.sha256(qemu.read_bytes()).hexdigest(),
        enabled_overflow_then_mask_and_unmask=positive,
        expected_enabled_overflow_sequence=(0x120,0x100,0x120),
        observed=dict(zip(NAMES,seen,strict=True)), expected=dict(zip(NAMES,EXPECTED,strict=True)),
        old_source_prediction=dict(zip(NAMES,OLD_SOURCE_PREDICTION,strict=True)),
        irq_pin_measured=False,
        latch_match=seen==EXPECTED and positive==(0x120,0x100,0x120))
    print(json.dumps(result,indent=2,sort_keys=True))
    if a.require_contract and not result['latch_match']: raise SystemExit(1)
