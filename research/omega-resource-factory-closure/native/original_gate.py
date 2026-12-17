"""Review private evidence from an ORIGINAL disc only. Never attest authenticity."""
from pathlib import Path
import argparse
import hashlib
import sys

def review(folder):
    groups = {
        'carrier': ['disc-label', 'recognition'],
        'open': ['cold-open'],
        'close': ['cold-close'],
        'reopen': ['reopen', 'reopen-close'],
        'provider DBVersion': ['cold-provider-version', 'reopen-provider-version'],
        'menu': ['cold-A','cold-B','reopen-B','reopen-A'],
    }
    seen = {}
    rows = {}
    for gate, slots in groups.items():
        rows[gate] = {}
        for slot in slots:
            files = list(folder.glob(slot+'.*'))
            if not files:
                reason = 'MISSING'
            elif len(files)!=1:
                reason = 'AMBIGUOUS'
            elif files[0].is_symlink() or not files[0].is_file():
                reason = 'NOT_REGULAR'
            elif not files[0].stat().st_size:
                reason = 'EMPTY'
            else:
                with files[0].open('rb') as stream:
                    key = hashlib.file_digest(stream,'sha256').hexdigest()
                if key in seen:
                    prev_gate,prev_slot = seen[key]
                    reason = rows[prev_gate][prev_slot] = 'REUSED: REVIEW'
                else:
                    seen[key] = gate,slot
                    reason = 'MANUAL REVIEW '+key
            rows[gate][slot] = reason
    return rows

if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('private_folder',type=Path)
    folder=p.parse_args().private_folder
    if not folder.is_dir():
        p.error('expected a private evidence directory')
    for gate,items in review(folder).items():
        for slot,result in items.items():
            print(gate, slot, result, sep=' | ')
    print('NO_GO: presence is not acceptance')
    sys.exit(3)
