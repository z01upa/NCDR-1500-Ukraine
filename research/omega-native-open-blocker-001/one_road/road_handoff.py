"""Cold ROM line-wrapper dependency probe; never asserts a draw or projection."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

VM_PIN = '9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'
PIN = (
    ('NavigationRem.dll', 0, 0xfd1000, 929724, '91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9'),
    ('NavigationRem.dll', 1, 0x10b4000, 140842, '87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751'),
    ('NavigationRem.dll', 2, 0x10d7000, 497977, 'f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3'),
    ('coredll.dll', 0, 0x1fa1000, None, '9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f'),
    ('coredll.dll', 1, 0x1fe1000, 420, '9402bb655bc3b7331a00f1219ef647565bbe517c74aa0e41026885785867d1cd'),
)

def probe(root, vm_path, receipt):
    if hashlib.sha256(vm_path.read_bytes()).hexdigest() != VM_PIN:
        raise ValueError('wrong execution harness revision')
    spec = importlib.util.spec_from_file_location('lab_vm', vm_path)
    vm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vm)
    blocks = []
    for name, section, base, size, sha in PIN:
        raw = (root/name/f'section_{section}.bin').read_bytes()
        if hashlib.sha256(raw).hexdigest() != sha:
            raise ValueError('wrong stock image')
        blocks.append((base, raw.ljust(size or len(raw), b'\0')))
    class Cold(vm.VM):
        def read(self, address, size):
            for base, raw in blocks:
                if base <= address <= base + len(raw) - size:
                    return bytes(self.mem.get(i, raw[i-base]) for i in range(address, address + size))
            return super().read(address, size)
    v = Cold(blocks[0][1])
    v.base = blocks[0][0]
    if receipt['block'] != 40 or receipt['edge'] != 18 or receipt['points'] != [[3622521,5001847,0],[3622546,5001850,0]]:
        raise ValueError('wrong shape witness')
    data = b''.join(struct.pack('<iiI', *point) for point in receipt['points'])
    view = 0x16000000
    desc, rot, dim, length, longest = (view + i*0x100 for i in range(1, 6))
    handoff = {}
    def setup(cpu):
        cpu.put(vm.STACK-0x1800, bytes(0x1800))
        cpu.put(vm.STACK+0x10, struct.pack('<4I',length,0,0,0))
        a = bytearray(64)
        struct.pack_into('<II',a,0x20,dim,desc)
        struct.pack_into('<I',a,0x3c,rot)
        cpu.put(view,a)
        cpu.put(desc,struct.pack('<4i',100,100,3622500,5001900))
        cpu.put(rot,struct.pack('<6i',0,0,32768,0,240,104))
        cpu.put(dim,struct.pack('<4i',0,0,209,480))
        cpu.put(length,bytes(4))
        cpu.put(longest,bytes(16))
    def observe(event):
        if event['pc']=='0x010780D0':
            r=event['registers_after']
            handoff.update(points=list(struct.iter_unpack('<ii',v.read(r['r4'],8*r['r5']))),
                           count=r['r5'], style=r['r7'])
    try:
        v.run(data, entry=0x104ab5c, abi={'r4':view,'r5':vm.NODE,'r6':2,'r7':longest},
              allowed=(0xfd1000,0x10b3fff), allowed_extra=((0x1fa1000,0x1fd1000),), budget=10000,
              setup=setup, watch=[(vm.STACK-0x1800,vm.STACK+0x40,'stack')],
              observer=observe)
    except ValueError as exc:
        if str(exc) != 'unmapped operand 00000000/4 at 0104a526':
            raise
    else:
        raise ValueError('expected cold graphics boundary was not observed')
    if handoff.get('count') != 2: raise ValueError('line entry not observed')
    return {'handoff':handoff, 'entry':'0x104ab5c','stop':'0x104a526','steps':v.steps,
            'primary_surface':int.from_bytes(v.read(0x10d8e0c,4),'little'),
            'render_engine':int.from_bytes(v.read(0x10d8e18,4),'little'),
            'argument_scope':'stock_road_transform_with_explicit_lab_viewport',
            'native_draw_reached':False}

if __name__ == '__main__':
    print(json.dumps(probe(Path(sys.argv[1]),Path(sys.argv[2]),json.loads(Path(sys.argv[3]).read_text())),sort_keys=True))
