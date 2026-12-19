#!/usr/bin/env python3
"""Independent external-only WDT reset control for QEMU 10.0.13 R2D.

The sole guest is our SH-4 reset fixture. A QMP host system_reset is used as
the modeled cold reset stimulus, not an electrical pin/power-cycle experiment.
"""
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

BASE = 0x0C3E0000
NAMES = ('phase', 'poweron_wtcnt', 'poweron_wtcsr', 'poweron_expevt', 'poweron_vbr',
         'poweron_sr', 'programmed_wtcnt', 'programmed_wtcsr', 'dirty_expevt', 'dirty_vbr',
         'post_reset_wtcnt', 'post_reset_wtcsr', 'post_reset_expevt', 'post_reset_vbr',
         'post_reset_sr', 'prior_phase_seen', 'live_wtcnt', 'live_wtcsr', 'polls')
QMP_SHA = '7e0dd5f65e8572e1a9ff1f3c50f39ae4386e27c4afe449a39f16103b35ce4191'
FIXTURE = Path(__file__).with_suffix('.S')
SR_MASK = 0x700080F0  # MD, RB, BL, FD, IMASK. Dont-care bits are intentionally ignored.
SR_RESET = 0x700000F0


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def qmp_factory(path):
    check(sha(path.read_bytes()) == QMP_SHA, 'unexpected pinned GENESIS 002 QMP helper')
    spec = importlib.util.spec_from_file_location('genesis2_qmp', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class QMP(mod.QMP):
        def __init__(self, proc):
            self.events = []
            super().__init__(proc)

        def receive(self):
            data = super().receive()
            if 'event' in data:
                self.events.append(data)
            return data

        def wait_reset(self):
            while not any(e['event'] == 'RESET' for e in self.events):
                self.receive()
            related = [e for e in self.events if e['event'] == 'RESET']
            check(len(related) == 1, f'multiple reset events: {related!r}')
            return related[0].get('data', {})

    return QMP


def build_fixture(prefix, tmp):
    o, elf, raw, flash = (tmp / n for n in ('fixture.o', 'fixture.elf', 'fixture.bin', 'fixture.flash'))
    for cmd in ([prefix+'as', '-little', '--isa=sh4', str(FIXTURE), '-o', str(o)],
                [prefix+'ld', '-EL', '-Ttext=0xa0000000', '--entry=_start', str(o), '-o', str(elf)],
                [prefix+'objcopy', '-O', 'binary', '-j', '.text', str(elf), str(raw)]):
        subprocess.run(cmd, check=True)
    body = raw.read_bytes()
    flash.write_bytes(body.ljust(16 * 1024 * 1024, b'\xff'))
    return flash, sha(body), len(body)


def unpack_fixture(q, target):
    return dict(zip(NAMES, struct.unpack('<19I', q.dump(BASE, 76, target))))


def wait_phase(q, phase, target, min_polls=0):
    end = time.monotonic() + 3
    while time.monotonic() < end:
        fields = unpack_fixture(q, target)
        if fields['phase'] == phase and fields['polls'] >= min_polls:
            return fields
        time.sleep(0.01)
    raise TimeoutError(f'fixture phase {phase} not reached; fields={fields!r}, pc={q.pc()}')


def read_fixture(q, phase, target):
    fields = unpack_fixture(q, target)
    check(fields['phase'] == phase, f'stopped fixture phase mismatch: {fields!r}')
    return fields


def disable_core():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def run(qemu, data, QMP, flash, tmp, baseline):
    log = tmp / ('stock.err' if baseline else 'patched.err')
    ram = tmp / 'mem'
    cmd = [qemu, '-M', 'r2d', '-nodefaults', '-nic', 'none', '-display', 'none', '-monitor', 'none',
           '-serial', 'none', '-qmp', 'stdio', '-S',
           '-drive', f'if=pflash,index=0,format=raw,readonly=on,file={flash}']
    if data:
        cmd += ['-L', str(data)]
    version = subprocess.check_output([qemu, '--version'], text=True).splitlines()[0]
    check('version 10.0.13' in version, f'unexpected QEMU build version: {version}')
    with log.open('wb') as stderr:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stdin=subprocess.PIPE,
                             stderr=stderr, preexec_fn=disable_core)
    try:
        q = QMP(p)
        initial_pc = q.pc()
        check(initial_pc == '0xa0000000', f'unexpected reset vector {initial_pc}')
        # No attached media other than the read-only guest fixture flash.
        attached = [b for b in q.do('query-block') if 'inserted' in b]
        check(len(attached) == 1 and attached[0]['inserted']['ro'] and
              Path(attached[0]['inserted']['file']).resolve() == flash.resolve(), f'block set: {attached!r}')
        q.do('cont')
        if baseline:
            code = p.wait(timeout=5)
            line = log.read_text().strip()
            check(code == -signal.SIGABRT and len(line.splitlines()) == 1 and
                  re.search(r'byte read to (?:SH7750_)?WTCNT(?:_A7)? \(0x0*1fc00008\) not supported', line, re.I),
                  f'expected stock WTCNT read failure; status {code}, stderr: {line!r}')
            return {'version': version, 'note': 'same synthetic fixture first documented WTCNT byte read',
                    'reset_pc': initial_pc, 'termination': 'SIGABRT', 'device_message': line}

        wait_phase(q, 17, ram, min_polls=1)
        q.do('stop')
        pre = read_fixture(q, 17, ram)
        check(tuple(pre[k] for k in NAMES[1:5]) == (0, 0, 0, 0), f'initial reset observation: {pre!r}')
        check(pre['poweron_sr'] & SR_MASK == SR_RESET, f'bad initial SR: {pre!r}')
        check(tuple(pre[k] for k in NAMES[6:10]) == (0x5D, 0x43, 0x1E0, 0xAC3E0100),
              f'guest did not change state before reset: {pre!r}')
        check(not any(pre[k] for k in NAMES[10:16]), 'post-reset fields present in first boot')
        check((pre['live_wtcnt'], pre['live_wtcsr']) == (0x5D, 0x43), 'initial actual MMIO poll mismatch')
        check(not any(e['event'] == 'RESET' for e in q.events), 'unexpected pre-stimulus reset')

        q.do('cont')
        wait_phase(q, 17, ram, min_polls=pre['polls']+1)
        q.do('stop')
        negative = read_fixture(q, 17, ram)
        check(negative['polls'] > pre['polls'] and (negative['live_wtcnt'], negative['live_wtcsr']) == (0x5D, 0x43)
              and not any(e['event'] == 'RESET' for e in q.events),
              'stop/resume alone changed actual MMIO state or triggered a reset')

        q.do('system_reset')
        event = q.wait_reset()
        check(event.get('guest') is False and event.get('reason') == 'host-qmp-system-reset',
              f'not a host reset: {event!r}')
        next_pc = q.pc()
        check(next_pc == initial_pc, f'reset did not return to the expected vector: {next_pc}')
        check(read_fixture(q, 17, ram) == negative, 'scratch RAM changed before the second guest vector')
        q.do('cont')
        wait_phase(q, 34, ram)
        q.do('stop')
        post = read_fixture(q, 34, ram)
        check(tuple(post[k] for k in NAMES[1:10]) == tuple(pre[k] for k in NAMES[1:10]),
              'second fixture phase overwrote the pre-reset observations')
        check(tuple(post[k] for k in NAMES[10:14]) == (0, 0, 0, 0), f'bad host-cold reset state: {post!r}')
        check(post['post_reset_sr'] & SR_MASK == SR_RESET and post['prior_phase_seen'] == 17,
              f'bad post-reset SR or prior phase: {post!r}')
        check(not log.read_text(), 'unexpected patched QEMU error output')

        def stable_values(fields):
            # Host scheduling can change the completed poll count, but not this comparison.
            return {k: v for k, v in fields.items() if k != 'polls'}

        return {'version': version, 'reset_pc_initial': initial_pc, 'reset_pc_host_qmp': next_pc,
                'reset_event': event, 'before_reset': stable_values(pre),
                'stop_resume_negative_fresh_mmio': {'counter': negative['live_wtcnt'],
                                                   'control': negative['live_wtcsr'], 'polls_increased': True},
                'after_host_reset': stable_values(post), 'retained_scratch_reused_only_to_detect_second_entry': True}
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        p.stdin.close()
        p.stdout.close()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--qemu', required=True, help='patched qemu-system-sh4 executable')
    p.add_argument('--qemu-data', type=Path)
    p.add_argument('--stock-qemu', help='optional unmodified 10.0.13 baseline executable')
    p.add_argument('--stock-qemu-data', type=Path)
    p.add_argument('--binutils-prefix', default='sh4-linux-gnu-')
    p.add_argument('--qmp-helper', type=Path,
                   default=Path(__file__).resolve().parents[1] / 'genesis_002' / 'emulation.py')
    args = p.parse_args()
    QMP = qmp_factory(args.qmp_helper)
    with tempfile.TemporaryDirectory(prefix='g3-wdt-extreset-') as directory:
        tmp = Path(directory)
        flash, code_sha, code_size = build_fixture(args.binutils_prefix, tmp)
        # Only the host cold control. Internal WDT reset category/retention is a separate experiment.
        result = {'scope': 'synthetic_SH7751R_R2D_host_QMP_cold_reset_only', 'siemens_rom': False,
                  'optical_media': False, 'ce_live': False, 'fixture_sha256': code_sha,
                  'fixture_size': code_size, 'qmp_helper_sha256': QMP_SHA}
        if args.stock_qemu:
            result['stock'] = run(args.stock_qemu, args.stock_qemu_data, QMP, flash, tmp, baseline=True)
        result['patched'] = run(args.qemu, args.qemu_data, QMP, flash, tmp, baseline=False)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
