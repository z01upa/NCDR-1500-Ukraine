#!/usr/bin/env python3
"""Independent physical alias readback for the separate optional PTEA-only follow-on."""
import argparse
import json
import re
import signal
import subprocess

from review_external_reset import check, disable_core
from watchdog_qtest import controller

P4 = 0xFF000034
AREA7 = 0x1F000034
WRITES = ((AREA7, P4, 0x05), (P4, AREA7, 0x0B), (AREA7, P4, 0x00))


def negative(wdt_only, bios, cpu):
    cmd = [wdt_only, '-M', 'r2d,accel=qtest', '-cpu', cpu, '-display', 'none', '-nodefaults',
           '-qtest', 'stdio', '-qtest-log', '/dev/null']
    if bios:
        cmd += ['-L', bios]
    data = 'writel 0x1f000034 0x5\nreadl 0xff000034\n'
    result = subprocess.run(cmd, input=data, capture_output=True, text=True, timeout=5,
                            preexec_fn=disable_core)
    check(result.returncode == -signal.SIGABRT and result.stdout.splitlines() == ['OK'] and
          re.search(r'long read to SH7750_PTEA_A7 \(0x0*1f000034\) not supported', result.stderr, re.I),
          f'{cpu}: unexpected WDT-only negative {result!r}')
    return {'documented_width_write_completed': True, 'attempted_read': f'{P4:#010x}',
            'result': 'SIGABRT', 'diagnostic': result.stderr.strip()}


def version(qemu):
    v = subprocess.check_output([qemu, '--version'], text=True).splitlines()[0]
    check('version 10.0.13' in v, f'unexpected QEMU {v}')
    return v


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--optional-qemu', required=True)
    p.add_argument('--wdt-only', required=True)
    p.add_argument('--qemu-data')
    a = p.parse_args()
    build_versions = {'wdt_only': version(a.wdt_only), 'wdt_and_optional_ptea': version(a.optional_qemu)}
    seen = []
    for cpu in ('sh7750r', 'sh7751r'):
        g = negative(a.wdt_only, a.qemu_data, cpu)
        cases = []
        with controller(a.optional_qemu, a.qemu_data, cpu) as q:
            for written, read, value in WRITES:
                # Reserved PTEA bits are zero. Do not test/assume the undefined reset value.
                q.write(written, value, width='l')
                got = q.read(read, width='l')
                check(got == value, f'{cpu}: alias set {value:#x}, returned {got:#x}')
                check(q.read(written, width='l') == value, f'{cpu}: source alias lost stored value')
                cases.append({'written_address': f'{written:#010x}', 'read_alias': f'{read:#010x}',
                              'written': value, 'read': got, 'source_alias_readback_matches': True})
        seen.append({'cpu': cpu, 'wdt_only_negative': g, 'optional_ptea_positive': cases})
    print(json.dumps({'scope': 'physical QEMU qtest MMIO without guest, no Siemens ROM or external bus',
                      'qemu_versions': build_versions, 'PTEA_reset_initial_value_asserted': False,
                      'results': seen}, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
