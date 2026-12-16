"""Additional review after stationary.check_receipt and reopen.review. No device I/O."""
import hashlib
import json
import sys
from pathlib import Path

FIELDS = {
    'open': ('open_mode',),
    'read': ('resource', 'bytes_read', 'mp0_sha256'),
    'register': ('identity',),
    'version': ('identity', 'source', 'value', 'provider_status'),
    'close': (),
}


def unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError('duplicate JSON key')
    return obj


def bind(doc, raw):
    if hashlib.sha256(raw).hexdigest() != doc['recording_sha256']:
        raise ValueError('recording digest')
    events = doc['events']
    if len(events) != 12:
        raise ValueError('expected two cycles')
    last = -1
    for i, event in enumerate(events):
        step = ('open', 'read', 'register', 'version', 'address', 'close')[i % 6]
        off = event['offset']
        if (event['event'] != step or type(off) is not int or
                not last < off < len(raw) or (off and raw[off-1] != 10)):
            raise ValueError('event order or line boundary')
        last = off
        end = raw.find(b'\n', off)
        if end <= off:
            raise ValueError('missing complete source line')
        row = json.loads(raw[off:end].decode('utf8'), object_pairs_hook=unique)
        if step == 'address':
            if row['event'] != 'menu_drawn' or row['selection'] != event['match']:
                raise ValueError('menu selection')
            fields = ('source',)
        else:
            if event['success'] is not True:
                raise ValueError('unsuccessful event')
            fields = ('event', 'success') + FIELDS[step]
        for field in ('session', 'provider') + fields:
            a, b = row[field], event[field]
            if type(a) not in (str, int, bool) or type(a) is not type(b) or a != b:
                raise ValueError(f'{i}:{field} differs from source')
    return dict(bound_source_lines=12, native_accepted=False, status='NO_GO',
                scope='additional source binding only; provenance requires review')


if __name__ == '__main__':
    try:
        receipt, log = map(Path, sys.argv[1:])
        print(json.dumps(bind(json.loads(receipt.read_bytes(), object_pairs_hook=unique),
                              log.read_bytes())))
    except (OSError, KeyError, TypeError, ValueError) as exc:
        sys.exit('NO_GO: evidence rejected: ' + str(exc))
    sys.exit(3)
