"""Stock CDFS PVD label projection on host-supplied original sectors, not optical I/O."""
import hashlib
import json
import struct
import sys
from pathlib import Path

ROM_SHA = 'ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906'
LOADER_SHA = '90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b'
VM_SHA = '9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'
SECTIONS = {
    'CD_7184': '0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd',
    'CD_7183': 'f905ec9bbb96dd6c8d7701d394aadc180f04604a5f1c801d976229387fccbbb6',
    'CD_7186': '58859ac41d4668cc5bb93cbe007881f3ac2bc1a11177ce8f52648c0ce64a996c',
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(rom_root, loader, vm_dir, *isos):
    assert sha(loader.read_bytes()) == LOADER_SHA
    assert sha((vm_dir / 's4_field_291.py').read_bytes()) == VM_SHA
    sys.path[:0] = [str(loader.parent), str(vm_dir)]
    from recover_modules import Image, ce_blocks
    from s4_field_291 import NODE, STACK, VM
    im = Image(rom_root)
    assert sha(im.b) == ROM_SHA
    rom = next(c for c in im.meta['rom_candidates'] if c['nummods'] == 154)
    module = next(m for m in rom['modules'] if m['name'].casefold() == 'cdfs.dll')
    vs, rva, ps, dp, real, fl = struct.unpack('<6I', im.read(module['o32_va'], 24))
    assert (rva, real) == (0x1000, 0x2871000) and fl & 0x20000000
    raw = im.read(dp, ps if fl & 0x2000 else min(ps, vs))
    code = ce_blocks(raw)[0] if fl & 0x2000 else raw
    assert sha(code) == 'b0587883ebb45028a9fc535a1d4caa1f9bc83c080b1771cd226e12d86929646d'

    def project(pvd):
        vm = VM(code)
        vm.base = 0x871000

        def setup(v):
            v.put(STACK+0x18, struct.pack('<I', NODE))
            v.put(0x87a700, b'\xfe'*66)

        vm.run(bytes(pvd), entry=0x874008, setup=setup, allowed=(0x874008,0x874032),
               stop_at=0x874034, budget=400)
        out = vm.read(0x87a700, 66)
        assert out == b''.join(bytes([n,0]) for n in pvd[0x28:0x48])+b'\0\0'
        assert vm.steps == 396
        return out

    assert len(isos) == len(SECTIONS)
    rows = {}
    for iso, (label, pin) in zip(isos, SECTIONS.items()):
        with iso.open('rb') as f:
            assert hashlib.file_digest(f, 'sha256').hexdigest() == pin
            f.seek(16*2048)
            pvd = f.read(2048)
        assert len(pvd) == 2048 and pvd[:7] == b'\x01CD001\x01'
        out = project(pvd)
        assert out.decode('utf-16le')[:-1].rstrip() == label
        assert project(pvd) == out
        adjacent = bytearray(pvd)
        adjacent[0x27] ^= 1
        adjacent[0x48] ^= 1
        assert project(adjacent) == out
        changed = bytearray(pvd)
        changed[0x28] ^= 1
        assert project(changed) != out
        rows[label] = dict(iso_sha256=pin, pvd_sha256=sha(pvd), output_sha256=sha(out),
                           steps=396, adjacent_change_ignored=True, field_change_observed=True)
    return dict(scope='caller-provided PVD; neither sector read nor registration executed', cases=rows)


if __name__ == '__main__':
    print(json.dumps(run(*(Path(s).resolve() for s in sys.argv[1:])), indent=2, sort_keys=True))
