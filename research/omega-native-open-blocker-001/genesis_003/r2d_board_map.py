"""Inspect QEMU R2D address mappings without running any OEM code or reading MMIO."""
import argparse
import json
import re
import subprocess
from pathlib import Path

# New targets derive from stock traces (not proof of physical device type).
PROBES = (
    ('ATAPI command base',0xb4000000,2,'Siemens OAL/ATAPI'),
    ('ATAPI control base',0xb6000000,2,'Siemens OAL/ATAPI'),
    ('ATAPI IRQ mask aperture',0xb2800000,1,'Siemens OAL'),
    ('optional debug UART bank 0',0xb900000e,1,'Siemens debug'),
    ('optional debug UART bank 1',0xb9a0000e,1,'Siemens debug'),
    ('debug mirror byte store',0xb9500000,1,'Siemens debug'),
    ('UART-like hardware aperture',0xb1000000,1,'Siemens NK/serial'),
    ('generic R2D IDE data positive',0xb4001000,2,'generic R2D'),
    ('generic R2D IDE control positive',0xb400080c,2,'generic R2D'),
    ('generic RAM positive',0xad4f17dc,4,'generic R2D'),
)


def run(qemu,system_data):
    args=[qemu,'-M','r2d','-S','-nodefaults','-display','none','-nic','none','-serial','none',
          '-drive','if=ide,index=0,media=cdrom','-monitor','stdio']
    if system_data:
        args.extend(('-L',str(system_data)))
    proc=subprocess.run(args,input='info mtree -f\nquit\n',text=True,capture_output=True,check=True,timeout=20)
    found=[x for x in proc.stdout.split('FlatView #') if ' AS "memory", root: system' in x]
    if len(found)!=1:
        raise ValueError('missing/ambiguous system FlatView')
    regs=[(int(lo,16),int(hi,16),name) for lo,hi,name in
        re.findall(r'^  ([a-f\d]+)-([a-f\d]+) \([^\n]+\): ([^\n]+)$',found[0],re.M)]
    rows=[]
    for label,va,w,scope in PROBES:
        if not 0xa0000000<=va<0xc0000000: raise ValueError('not P2')
        pa=va & 0x1fffffff
        rows.append(dict(label=label,mapped_span_probe_bytes=w,P2_virt=hex(va),physical=hex(pa),scope=scope,
                         containing_flatview_regions=[n for a,b,n in regs if a<=pa<=b+1-w]))
    if any(not z['containing_flatview_regions'] for z in rows[-3:]):
        raise ValueError('generic platform positive controls failed')
    return dict(qemu=subprocess.check_output([qemu,'--version'],text=True).splitlines()[0],rows=rows,
        scope='actual R2D system FlatView at reset with empty ATAPI drive, CPU paused',
        register_values_observed=False, stock_code_executed=False,
        no_binding_status='named mappings only, no assumptions for unmapped accesses')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--qemu',default='qemu-system-sh4')
    p.add_argument('--qemu-data',type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.qemu,a.qemu_data),sort_keys=True,indent=2))
