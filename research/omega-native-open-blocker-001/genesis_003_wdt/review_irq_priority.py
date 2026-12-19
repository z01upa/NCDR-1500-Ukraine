#!/usr/bin/env python3
"""Discriminate the standalone WDT from the older SH4 INTC priority limitation."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

import wdt_test as t

# Renesas R01UH0457EJ0401 §§5.6.3(3), 19.4.1: clear BL, and event priority > SR.IMASK.
CASE = 18
COMPARISONS = ((4, 3), (4, 4), (4, 7), (4, 15))


def change_one(source, pattern, substitute):
    modified, count = re.subn(pattern, substitute, source, flags=re.M)
    t.demand(count == 1, f'one fixture literal expected: {pattern!r}')
    return modified


def one(args, temp, source, priority, mask):
    modified = change_one(source, r'^(Unmask:\s+\.long )0x40000000$',
                          lambda x: f'{x[1]}{(0x40000000 | (mask << 4)):#010x}')
    modified = change_one(modified, r'^(Priority:\s+\.long )0x0000f000$',
                          lambda x: f'{x[1]}{(priority << 12):#010x}')
    t.FIXTURE = temp / f'fixture_{priority}_{mask}.S'
    t.FIXTURE.write_text(modified)
    try:
        outcome = t.run_case(args, CASE)
    finally:
        t.FIXTURE = original
    g = outcome['guest']
    t.demand(outcome['terminal'] == 'guest_end_marker' and g['magic'] == t.MAGIC and
             g['case'] == CASE and g['outcome'] == 1 and not g['exception'] and
             not outcome['qmp_events_first_8'] and g['count_4_or_iprb_or_ram'] == priority << 12,
             f'invalid synthetic IRQ control {outcome!r}')
    arrived = bool(g['irq_count'])
    t.demand(g['irq_count'] == int(arrived) and g['count_0'] < 0xf8 and not g['csr_0'] & 0x10 and
             g['csr_3_or_intevt'] == (0x560 if arrived else 0) and
             bool(g['csr_0'] & 0x08) != arrived,
             f'expected interval overflow (ISR clears IOVF only if delivered): {g!r}')
    return {'iprb_priority': priority, 'sr_imask': mask, 'expected_delivery': priority > mask,
            'observed_delivery': arrived, 'guest_vector': g['csr_3_or_intevt'],
            'wtcsr_after_interval': g['csr_0'], 'iprb_readback': g['count_4_or_iprb_or_ram'],
            'authored_fixture_sha256': outcome['fixture']['sha256']}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--qemu', required=True)
    p.add_argument('--qemu-data', type=Path)
    p.add_argument('--binutils-prefix', default='sh4-linux-gnu-')
    args = p.parse_args()
    args.icount_shift, args.source_clock_hz, args.timeout = 5, 60_000_000, 4
    version = subprocess.check_output([args.qemu, '--version'], text=True).splitlines()[0]
    t.demand('version 10.0.13' in version, f'unexpected QEMU build {version}')
    source = original.read_text()
    with tempfile.TemporaryDirectory(prefix='g3-wdt-irq-review-') as d:
        results = [one(args, Path(d), source, *test) for test in COMPARISONS]
    mismatches = [[x['iprb_priority'], x['sr_imask']] for x in results
                  if x['expected_delivery'] != x['observed_delivery']]
    print(json.dumps({'scope': 'authored R2D only, no Siemens or Windows CE', 'version': version,
                      'base_fixture_sha256': t.digest(source.encode()), 'results': results,
                      'mismatches_priority_imask': mismatches,
                      'renesas_complete_mask_contract': not mismatches}, sort_keys=True, indent=2))


original = t.FIXTURE

if __name__ == '__main__':
    main()
