"""Read-only replay: recover stock DEVICE registry choices and instruction witnesses."""
import argparse
import hashlib
import json
import re
import runpy
import struct
from pathlib import Path

BASE = 0x8C1F0000
IMAGE_SHA = 'ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906'
FDF_SHA = 'd297d85d21ef7e3fd540416b46ee3bbebec099f6ac1fc58ef276d61186782490'
DECODER_SHA = '90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b'


def sha(b):
    return hashlib.sha256(b).hexdigest()


def inspect(image, decoder):
    import pypcode
    if sha(image) != IMAGE_SHA or sha(decoder.read_bytes()) != DECODER_SHA:
        raise ValueError('not the pinned image and decoder')

    def mem(va, n):
        if not BASE <= va <= BASE + len(image) - n:
            raise ValueError('outside recovered image')
        return image[va-BASE:va-BASE+n]

    def label(va):
        return mem(va, 60).split(b'\0', 1)[0].decode('ascii').lower()

    ce = runpy.run_path(str(decoder))['ce_blocks']
    toc = 0x8D2F6720
    files = toc + 154 * 32
    entries = {}
    for i in range(619):
        attr, _, _, full, stored, n, ptr = struct.unpack('<7I', mem(files + i*28, 28))
        if label(n) != 'default.fdf':
            continue
        entries['default.fdf'] = (attr, full, stored, ptr)
    attr, full, stored, ptr = entries['default.fdf']
    fdf = ce(mem(ptr, stored))[0][:full] if attr & 0x800 else mem(ptr, full)
    if sha(fdf) != FDF_SHA:
        raise ValueError('wrong FDF')
    drivers = {}
    p = 8
    current = ''
    while p < len(fdf):
        extent, kind, typ, units, size = struct.unpack_from('<5H', fdf, p)
        stop, data = p+4+extent, p+10+2*units
        if stop != data+size or stop > len(fdf):
            raise ValueError(f'bad extent at {p:x}')
        key = fdf[p+10:data].decode('utf-16le')
        if not key.endswith('\0'):
            raise ValueError(f'bad key at {p:x}')
        name = key[:-1]
        if kind == 1:
            current = name.lower() if typ == 2 else ''
            if re.fullmatch(r'drivers\\builtin\\[^\\]+', current):
                if current in drivers:
                    raise ValueError(f'duplicate {current}')
                drivers[current] = {'key_at': p, 'values': {}}
        elif kind == 2 and current in drivers:
            raw = fdf[data:stop]
            if typ == 1 or (typ == 4 and len(raw) == 4):
                val = raw.decode('utf-16le').rstrip('\0') if typ == 1 else int.from_bytes(raw, 'little')
                drivers[current]['values'][name] = {'at': p, 'value': val}
        p = stop
    _, _, _, o, _ = next(struct.unpack('<5I', mem(toc+i*32+12, 20)) for i in range(154)
            if label(struct.unpack('<I', mem(toc+i*32+16, 4))[0]) == 'device.exe')
    vs, _, ps, addr, base, flags = struct.unpack('<6I', mem(o,24))
    raw = mem(addr, ps if flags & 0x2000 else min(ps,vs))
    b = ce(raw)[0][:vs] if flags & 0x2000 else raw
    ctx = pypcode.Context('SuperH4:LE:32:default')

    def at(va):
        p = va-base
        i = ctx.disassemble(b[p:p+2], va).instructions[0]
        w, = struct.unpack_from('<H', b, p)
        row = [hex(va), i.mnem, i.body]
        if w >> 12 == 13:
            literal = ((va+4) & ~3) + (w & 255)*4
            row.append(hex(struct.unpack_from('<I', b, literal-base)[0]))
        return row

    anchors = {
        'prefix_and_index': [0x130A4,0x130AE,0x130D0,0x130DA,0x130DE,0x130E0,0x130E2,0x130E4,0x1478C],
        'scan_same_prefix_and_index': [0x13238,0x1323E,0x13244,0x1324C,0x13252,0x1325C,0x13268,0x1326A,0x13274,0x13276,0x1328C,0x1328E,0x13294,0x132B6,0x132BA,0x132BE],
        'name_and_dispatch': [0x13304,0x13306,0x13362,0x13370,0x13372,0x13374,0x13376,0x133C2,0x133C6,0x133CC,0x133D0,0x133D2,0x133D8],
        'post_activation_transaction': [0x12C18,0x12C24,0x12C2A,0x12C2C,0x12C2E,0x12C30,0x12C42,0x12C46,0x12C48,0x12C4C,0x12C4E,0x14834,0x14828,0x14750],
    }
    out = {name:[at(va) for va in vas] for name,vas in anchors.items()}
    optical = drivers[r'drivers\builtin\atapi']
    ata_prefix_keys = [k for k,d in drivers.items() if d['values'].get('Prefix',{}).get('value','').upper()=='ATA']
    flash = drivers[r'drivers\builtin\flashfx']
    return dict(scope='static instruction/registry evidence only, no driver or API executed', image_sha256=sha(image),
                fdf_sha256=sha(fdf), code_sha256=sha(b), optical=optical,
                only_builtin_ata_keys=ata_prefix_keys, flash_control=flash,
                device_code=out, live_handle_or_ioctl_result_observed=False)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('addressed_image',type=Path)
    p.add_argument('decoder',type=Path)
    a = p.parse_args()
    print(json.dumps(inspect(a.addressed_image.read_bytes(),a.decoder),sort_keys=True,indent=2))
