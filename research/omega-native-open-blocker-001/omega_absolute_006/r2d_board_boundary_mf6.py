"""Compare exact R2D board source against already proved OEM optical/graphics mappings."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

R2D_FILES = {
    "10.0.13": (
        "98f88efe8f07067667b8d9b1a5ce9551d34036c1",
        "e67355e6f3dc82aa9435dd337c85ebf1222b2cc4f49aa46d3a6e4910abea45a7",
        "86d33c90ba81f6cf7fc5777433282afca77d3533a27461ddfcce4010726948ec"),
    "11.2.0": (
        "88504569ca0b866453260fbc01f7990bbbf40b47",
        "8e39642dc3d9890863f07e986bfc128e28e4919f972976bab3fb95ba1961a752",
        "14aafc6dfc257e78b2d4f8d5533245a93c42d6f27f1da5935909b63b573853dd"),
}
OEM_PIN = "f1214f44de1a8c39ac6a3727535af7d2818d8842f91aa67e71d0fd293e3deb24"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def groups(raw, expr):
    found = re.findall(expr,raw)
    need(len(found)==1,f"missing/ambiguous source anchor: {expr}")
    return found[0]


HEAD = r"""
#include <stdio.h>
#include <stdint.h>
typedef struct { uint16_t irlmon, irlmsk; int *irl; } r2d_fpga_t;
static void qemu_set_irq(int *next, int n) { *next = n; }
"""
TAIL = r"""
int main(void) {
    int irl = -1;
    r2d_fpga_t x = {.irlmsk=0,.irlmon=0,.irl=&irl};
    r2d_fpga_irq_set(&x,CF_IDE,1); printf("%d ",irl);
    /* Only the upstream model's mask selectors in their documented input domain. */
    x.irlmsk = 1 << 6;
    update_irl(&x); printf("%d ",irl);
    x.irlmsk = irqtab[CF_IDE].msk;
    update_irl(&x); printf("%d ",irl);
    x.irlmsk |= irqtab[SM501].msk;
    r2d_fpga_irq_set(&x,SM501,1); printf("%d ",irl);
    r2d_fpga_irq_set(&x,CF_IDE,0); printf("%d ",irl);
    r2d_fpga_irq_set(&x,SM501,0); printf("%d\n",irl);
    return 0;
}
"""


def irq_leaf(s, cc):
    enum_start = s.index("enum r2d_fpga_irq {")
    enum_end = s.index("};",enum_start)+2
    leaf_start = s.index("static const struct { short irl; uint16_t msk; } irqtab")
    leaf_end = s.index("static uint64_t r2d_fpga_read",leaf_start)
    leaf = s[enum_start:enum_end] + "\n" + s[leaf_start:leaf_end]
    with tempfile.TemporaryDirectory(prefix="mf6-r2d-irq-") as tmp:
        src=Path(tmp)/"test.c"
        exe=Path(tmp)/"test"
        src.write_text(HEAD+leaf+TAIL)
        subprocess.run([cc,"-std=c11","-Wall","-Wextra","-Werror","-O2",
                        "-o",str(exe),str(src)],check=True,timeout=15,capture_output=True)
        levels = [int(x) for x in subprocess.check_output([str(exe)],timeout=5).split()]
    need(levels==[0,0,14,14,11,0],"unexpected asserted/masked IRQ behavior")
    return {"source_sha256":sha(leaf.encode()),**dict(zip(
        ("masked_all","only_wrong_mask_bit_0x40","cf_only","cf_and_video",
         "released_cf_keeps_video","both_released"),levels,strict=True))}


def board(source, cc):
    version = (source/"VERSION").read_text().strip()
    need(version in R2D_FILES,"unpinned profile")
    commit, rpin, ipin = R2D_FILES[version]
    r = (source/"hw/sh4/r2d.c").read_bytes()
    i = (source/"hw/ide/mmio.c").read_bytes()
    need((sha(r),sha(i)) == (rpin,ipin), "wrong upstream board sources")
    b = r.decode()
    mmio = i.decode()
    q = b[b.index('dev = qdev_new("sysbus-sm501")'):b.index('/*\n     * Onboard flash memory')]
    g,v = q.split('/* onboard CF')
    gfx = [int(x,16) for x in re.findall(r"sysbus_mmio_map\(busdev, \d, (0x[\da-f]+)\);",g)]
    cf = [int(x,16) for x in re.findall(r"sysbus_mmio_map\(busdev, \d, (0x[\da-f]+)\);",v)]
    fpga = int(groups(b,r"fpga = r2d_fpga_init\(address_space_mem, (0x[\da-f]+), sh7750_irl"),16)
    fpga_length = int(groups(b,r'\"r2d-fpga\", (0x[\da-f]+)\);'),16)
    shift = int(groups(v,r'qdev_prop_set_uint32\(dev, "shift", (\d+)\);'))
    registers = [int(groups(mmio,rf'\"ide-mmio\.{k}\", (\d+) << s->shift\);')) << shift
                 for k in (1,2)]
    need((gfx,cf,fpga,fpga_length,registers) ==
         ([0x10000000,0x13E00000],[0x14001000,0x1400080C],
          0x04000000,0x40,[32,4]),"R2D MMIO anchors changed")
    need("fpga->irq[SM501]" in g and "fpga->irq[CF_IDE]" in v,
         "R2D interrupt wiring changed")
    return dict(version=version,commit=commit,board_source_sha256=rpin,
                ide_mmio_source_sha256=ipin,cf_mmio_window_starts=cf,cf_mmio_bytes=registers,
                cf_step_shift=shift,sm501_vram_mmio_and_regs=gfx,
                fpga_mmio=[fpga,fpga_length],isolated_c_source_irq=irq_leaf(b,cc))


def compare(oem, q):
    need(sha(oem)==OEM_PIN,"wrong stock prerequisite evidence")
    o = json.loads(oem)
    a = o["optical_static"]
    g = o["graphics_static"]
    p2 = tuple(int(a[x],16) for x in ("command_p2","control_p2"))
    ddi = tuple(int(k["literal"],16) for k in g["relevant"]
                if k.get("literal") in {"0xa5000000","0xa4000000"})
    need(p2==(0xB4000000,0xB6000000) and ddi==(0xA5000000,0xA4000000),
         "stock board evidence changed")
    p2_physical = [n & 0x1FFFFFFF for n in p2]
    ddi_physical = [n & 0x1FFFFFFF for n in ddi]
    for x in q:
        need(all(not (mmio < oem_mmio + 256 and oem_mmio < mmio + length)
                for mmio,length in zip(x["cf_mmio_window_starts"],x["cf_mmio_bytes"],strict=True)
                for oem_mmio in p2_physical),
             "R2D CF mapping now overlaps an OEM projected window")
        need(x["fpga_mmio"][0]==ddi_physical[1] and ddi_physical[0] not in x["sm501_vram_mmio_and_regs"],
             "R2D board memory conflict no longer matches")
    return dict(scope="static board address comparison + isolated official R2D FPGA pure-C level leaf",
                oem_evidence_sha256=OEM_PIN,stock_optical_projected_physical_windows=p2_physical,
                stock_ddi_projected_physical_windows=ddi_physical,
                stock_optical_oem_source_index_site=o["peripheral_irq_slot_controls"]["atapi"]["source_index"],
                stock_optical_event_key=o["peripheral_irq_slot_controls"]["atapi"]["event_key_in_vector_table"],
                stock_optical_static_sysintr=o["peripheral_irq_slot_controls"]["atapi"]["static_oem_return_code"],
                stock_ddi_static_sysintr=o["peripheral_irq_slot_controls"]["display"]["static_oem_return_code"],
                r2d_fpga_conflicts_with_stock_ddi_vram_start=True,
                compared_versions=q,full_emulator_run=False,guest_irq_observed=False,
                direct_r2d_oem_mmio_compatible=False,atlas_surface_created=False,model_passes_w32a_gate=False,
                release="NO_GO")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("oem_receipt",type=Path)
    p.add_argument("sources",type=Path,nargs="+")
    p.add_argument("--cc",default="cc")
    a=p.parse_args()
    variants=[board(src,a.cc) for src in a.sources]
    variants.sort(key=lambda x:x["version"])
    need(len(variants)==len({x["version"] for x in variants}),"duplicate release")
    print(json.dumps(compare(a.oem_receipt.read_bytes(),variants),sort_keys=True,indent=2))


if __name__=="__main__":
    main()
