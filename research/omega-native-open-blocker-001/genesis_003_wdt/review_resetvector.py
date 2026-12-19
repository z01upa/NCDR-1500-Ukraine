#!/usr/bin/env python3
"""Probe reset vector precedence when R2D's direct-loader entry is not the SH-4 reset vector."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import struct
import tempfile
import time

from review_external_reset import BASE, SR_MASK, SR_RESET, check, disable_core, qmp_factory, sha

FIXTURE = Path(__file__).with_suffix('.S')
NAMES = ('phase', 'prior_phase', 'wtcsr_at_reset_entry', 'wtcnt_after_freeze',
         'expevt', 'vbr', 'sr', 'wtcnt_at_reset_entry', 'wtcnt_after_wait_without_write')
CASES = (('external_host_cold', 0xa547, 51, 0, 0),
         ('internal_wdt_power_on', 0xa5c7, 34, 0xd7, 0),
         ('internal_wdt_manual', 0xa5e7, 34, 0xf7, 0x20))


def build(prefix, tmp, key, label):
    def one(direct, load_address):
        o, elf, raw = (tmp / f'{label}.{direct}.{e}' for e in ('o', 'elf', 'bin'))
        for cmd in ([prefix+'as', '-little', '--isa=sh4', '--defsym', f'DIRECT={direct}',
                     '--defsym', f'CONTROL_WRITE={key}', str(FIXTURE), '-o', str(o)],
                    [prefix+'ld', '-EL', f'-Ttext={load_address:#010x}', '--entry=_start', str(o), '-o', str(elf)],
                    [prefix+'objcopy', '-O', 'binary', '-j', '.text', str(elf), str(raw)]):
            subprocess.run(cmd, check=True)
        return raw

    flash_raw = one(0, 0xa0000000).read_bytes()
    flash = tmp / f'{label}.flash'
    flash.write_bytes(flash_raw.ljust(16 * 1024 * 1024, b'\xff'))
    return flash, one(1, 0xac800000), sha(flash_raw)


def wait(q, phase, tmp):
    last = None
    for attempt in range(200):
        last = dict(zip(NAMES, struct.unpack('<9I', q.dump(BASE, 36, tmp / 'ram'))))
        if last['phase'] == phase:
            return last
        check(last['phase'] in (0, 17), f'unexpected vector reached instead of phase {phase}: {last!r}')
        time.sleep(0.01)
    raise TimeoutError(f'fixture stalled: {last!r}; PC={q.pc()}')


def run(args, QMP, tmp, case):
    label, key, phase, csr, evt = case
    flash, kernel, flash_sha = build(args.binutils_prefix, tmp, key, label)
    log = tmp / f'{label}.err'
    trace = tmp / f'{label}.trace'
    cmd = [args.qemu, '-M', 'r2d', '-nodefaults', '-nic', 'none', '-display', 'none', '-monitor', 'none',
           '-serial', 'none', '-qmp', 'stdio', '-S', '-icount', 'shift=0,align=off,sleep=off',
           '-trace', 'enable=sh7750_wdt_*', '-D', str(trace), '-kernel', str(kernel),
           '-drive', f'if=pflash,index=0,format=raw,readonly=on,file={flash}']
    if args.qemu_data:
        cmd += ['-L', str(args.qemu_data)]
    with log.open('wb') as stderr:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stdin=subprocess.PIPE,
                             stderr=stderr, preexec_fn=disable_core)
    try:
        q = QMP(p)
        initial = q.pc()
        check(initial == '0xac800000', f'R2D direct loader not effective: {initial}')
        blocks = [b for b in q.do('query-block') if 'inserted' in b]
        check(len(blocks) == 1 and blocks[0]['inserted']['ro'] and
              Path(blocks[0]['inserted']['file']).resolve() == flash.resolve(), 'unexpected block devices')
        q.do('cont')
        host_pc = None
        if label == 'external_host_cold':
            wait(q, 17, tmp)
            q.do('stop')
            q.do('system_reset')
            q.wait_reset()
            host_pc = q.pc()
            check(host_pc == initial, 'the external reset should preserve R2D direct-loader policy')
            q.do('cont')
        result = wait(q, phase, tmp)
        q.do('stop')
        events = [(e['event'], e.get('data', {})) for e in q.events if e['event'] in ('WATCHDOG', 'RESET')]
        expected_events = {
            'external_host_cold': [('RESET', {'guest': False, 'reason': 'host-qmp-system-reset'})],
            'internal_wdt_power_on': [('WATCHDOG', {'action': 'reset'}),
                                      ('RESET', {'guest': True, 'reason': 'guest-reset'})],
            'internal_wdt_manual': [],  # CPU-only reset does not reset the R2D machine.
        }
        check(events == expected_events[label], f'{label}: unexpected reset events {events!r}')
        check(result['prior_phase'] == 17 and result['wtcsr_at_reset_entry'] == csr and
              result['expevt'] == evt and result['vbr'] == 0 and result['sr'] & SR_MASK == SR_RESET,
              f'{label}: bad entry receipt {result!r}')
        lines = trace.read_text().splitlines() if trace.exists() else log.read_text().splitlines()
        overflows = [m.group(1) for x in lines if (m := re.search(r'sh7750_wdt_overflow (.*)$', x))]
        resets = [m.group(1) for x in lines if (m := re.search(r'sh7750_wdt_reset (.*)$', x))]
        if phase == 51:
            check(not overflows and not resets and result['wtcnt_after_freeze'] == 0,
                  f'external reset affected by WDT: {overflows!r}, {resets!r}')
        else:
            manual = 1 if evt else 0
            check(len(overflows) == len(resets) == 1 and
                  re.fullmatch(rf'manual={manual} wtcnt=0x[0-9a-f]{{2}} wtcsr=0x{csr:02x}', resets[0]),
                  f'no matching actual internal WDT handoff: {overflows!r}, {resets!r}')
            delta = result['wtcnt_after_wait_without_write'] - result['wtcnt_at_reset_entry']
            check(1 <= delta <= 5, f'{label}: WTCNT did not continue plausibly without writes: {result!r}')
        return {'case': label, 'initial_pc': initial, 'host_reset_pc_if_stimulated': host_pc,
                'after_reset_entry': 'pflash_at_a0000000' if phase == 34 else 'direct_veneer_at_ac800000',
                'fixture_registers': result, 'qmp_system_events': events,
                'observed_wdt_overflows': overflows, 'observed_internal_wdt_entry': resets,
                'pflash_firmware_sha256': flash_sha, 'direct_veneer_sha256': sha(kernel.read_bytes())}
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu', required=True)
    parser.add_argument('--qemu-data', type=Path)
    parser.add_argument('--binutils-prefix', default='sh4-linux-gnu-')
    parser.add_argument('--qmp-helper', type=Path,
                        default=Path(__file__).resolve().parents[1] / 'genesis_002' / 'emulation.py')
    args = parser.parse_args()
    version = subprocess.check_output([args.qemu, '--version'], text=True).splitlines()[0]
    check('version 10.0.13' in version, f'unexpected QEMU build: {version}')
    QMP = qmp_factory(args.qmp_helper)
    with tempfile.TemporaryDirectory(prefix='g3-wdt-vector-') as d:
        results = [run(args, QMP, Path(d), case) for case in CASES]
    print(json.dumps({'scope': 'two authored SH4 payloads; R2D direct-loader negative discriminator',
                      'version': version, 'siemens_rom': False, 'optical_media': False,
                      'ce_live': False, 'results': results}, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
