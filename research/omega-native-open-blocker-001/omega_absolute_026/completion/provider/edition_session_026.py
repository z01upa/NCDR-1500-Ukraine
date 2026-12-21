"""Transactional, host-only, scoped multi-member sessions atop O026 Catalog.

Reopen duplicates a read-only view into a fully SHA-verified private snapshot;
pins identify exact manifest bytes, NOT authenticity or native system state.
"""
import argparse
from contextlib import ExitStack
import hashlib
import json
import sys
import threading
from catalog_provider import Catalog, check, old


class EditionSession:
    def __init__(self):
        self._lock = threading.RLock()
        self._stack = ExitStack()
        self._members = {}
        self._generation = 0
        self._closed = False

    @property
    def generation(self):
        with self._lock:
            return self._generation

    def replace(self, catalog, bindings, expected_generation=0):
        """Validate the complete requested scope before making any member visible.

        Caller selects the exact needed keys from a catalog trusted by its pin.
        Returns generation token; previously opened streams keep their own bytes.
        Never amends caller manifests. All filesystem snapshots are transient.
        """
        bindings = tuple(bindings)
        check(0 < len(bindings) <= 256, 'invalid scoped set size')
        with self._lock:
            check(not self._closed and type(expected_generation) is int and
                  expected_generation == self._generation, 'stale or closed generation')
            members = {}
            with ExitStack() as pending:
                for b in bindings:
                    check(b.key not in members, 'duplicate scoped key')
                    members[b.key] = pending.enter_context(catalog.open(b))
                previous = self._stack
                self._stack = pending.pop_all()
                self._members = members
                self._generation += 1
                previous.close()
                return self._generation

    def open(self, key, generation=None):
        with self._lock:
            check(not self._closed and self._generation > 0, 'session not active')
            check(generation is None or (type(generation) is int and generation == self._generation),
                  'stale generation requested')
            if key not in self._members:
                raise FileNotFoundError('member outside admitted scope')
            h = self._members[key]
            return h.region(0, h.size)

    def close(self):
        with self._lock:
            self._closed = True
            self._members.clear()
            self._stack.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument('--directory'); src.add_argument('--benelux-image')
    p.add_argument('--pin'); p.add_argument('--manifest')
    p.add_argument('--key',action='append',required=True)
    p.add_argument('--chunk',type=int,default=1<<18)
    a=p.parse_args()
    try:
        check(0 < a.chunk <= old.CHUNK, 'invalid block size')
        if a.directory:
            check(a.pin and a.manifest, 'exact manifest and pin required')
            c = Catalog.directory(a.directory,a.manifest,a.pin)
        else:
            check(a.pin is None and a.manifest is None,'image uses fixed original pins')
            c = Catalog.benelux(a.benelux_image)
        with c, EditionSession() as s:
            g=s.replace(c,[c.bind(k) for k in a.key])
            rows=[]
            for k in sorted(a.key):
                with s.open(k,g) as f:
                    h=hashlib.sha256();n=0
                    while b:=f.read(a.chunk):
                        h.update(b);n+=len(b)
                    check(n==f.binding.size and h.hexdigest()==f.binding.sha256,'stream readback differs')
                    rows.append(dict(key=k,size=n,sha256=h.hexdigest()))
            print(json.dumps(dict(schema='ncdr.026.scoped-stream/1',origin='HOST_ONLY',
                                  edition_pin=c.pin,generation=g,members=rows),sort_keys=True))
        return 0
    except (KeyError, ValueError, TypeError, OSError) as e:
        print('scope refused: '+str(e),file=sys.stderr)
        return 2

if __name__ == '__main__':
    raise SystemExit(main())
