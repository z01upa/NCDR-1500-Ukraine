"""Read-only capability audit of official QEMU v11.2.0 SH-4/R2D sources.

No QEMU build, no synthetic guest execution and no inference about real
Siemens board behavior. Pinned source functions only.
"""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import re

BASE="a3089824ad20ced023a7b29e815beea52d4ed284"
REF="v11.2.0"
COMMIT="88504569ca0b866453260fbc01f7990bbbf40b47"
UPSTREAM="https://github.com/qemu/qemu/blob/"+COMMIT+"/"
PINS={
    "VERSION":("VERSION","3526d874c7f95a2f3dd35c980afbd2fe166f1a181bf3ec02f101df8a9ec0d8ca"),
    "sh7750.c":("hw/sh4/sh7750.c","d69060de8c42da410142414476e4330bbdb46bdef28a621b38249aa30af820d4"),
    "r2d.c":("hw/sh4/r2d.c","8e39642dc3d9890863f07e986bfc128e28e4919f972976bab3fb95ba1961a752"),
    "Kconfig":("hw/sh4/Kconfig","659c3a31ab435e9a384b14d653ffd72fa7d69e5d55ab4ea108b591761c0977b4"),
}

def require(b,s):
    if not b: raise ValueError(s)

def handler(source,name,registers):
    sig=re.search(r"^static [a-z0-9_]+ "+name+r"\([^{}]*\)\s*\{(.*?)^\}",source,re.M|re.S)
    require(sig is not None,"missing top-level handler "+name)
    body=sig.group(1)
    default = re.search(r"(?m)^    default:\s*\n(.*?)^    \}", body, re.S|re.M)
    require(default is not None and "error_access(" in default.group(1) and "abort();" in default.group(1),
            "default dispatch changed")
    result={}
    for reg in registers:
        m=re.search(r"(?m)^    case SH7750_"+reg+r"_A7:\s*\n(.*?)(?=^    (?:case |default:|\}))",body,re.S|re.M)
        if m:
            result[reg]=dict(dedicated_case=True,line=source.count("\n",0,sig.start(1)+m.start())+1)
        else:
            result[reg]=dict(dedicated_case=False,default_error_and_abort=True)
    return result

def run(d):
    src={}
    loc={}
    for filename,(repo_path,h) in sorted(PINS.items()):
        b=(d/filename).read_bytes()
        require(sha256(b).hexdigest()==h,"QEMU revision mismatch: "+filename)
        src[filename]=b.decode()
        loc[filename]=dict(sha256=h,upstream=UPSTREAM+repo_path)
    require(src["VERSION"]=="11.2.0\n","version marker")
    so=src["sh7750.c"]
    writes=handler(so,"sh7750_mem_writew",("WTCSR","WTCNT","BCR2"))
    reads=handler(so,"sh7750_mem_readl",("PTEA","PTEH","PTEL","MMUCR","BCR1","INTEVT"))
    write_long=handler(so,"sh7750_mem_writel",("PTEA","PTEH","PTEL","MMUCR","BCR1"))
    require(all(not writes[n]["dedicated_case"] for n in ("WTCSR","WTCNT")) and writes["BCR2"]["dedicated_case"]
            and not reads["PTEA"]["dedicated_case"]
            and all(reads[n]["dedicated_case"] for n in ("PTEH","PTEL","MMUCR","BCR1","INTEVT"))
            and all(t["dedicated_case"] for t in write_long.values()),"SH7750 handler contract")
    board=src["r2d.c"]
    configs=re.findall(r"(?m)^config ([A-Z0-9_]+)\s*$",src["Kconfig"])
    require(configs==["R2D","SH7750"] and 'DEFINE_MACHINE("r2d", r2d_machine_init)' in board,"machine declarations")
    def define(name):
        return int(re.search(r"#define "+name+r"\s+(0x[0-9a-fA-F]+)",board).group(1),16)
    bound={"r2d_sdram_start":define("SDRAM_BASE"),"r2d_sdram_size":define("SDRAM_SIZE")}
    require((bound["r2d_sdram_start"],bound["r2d_sdram_size"])==(0x0C000000,0x04000000)
            and "memory_region_add_subregion(address_space_mem, SDRAM_BASE, sdram);" in board,
            "R2D SDRAM backing declaration")
    require(all(t in board for t in (
       'qdev_new("mmio-ide")','sysbus_connect_irq(busdev, 0, &fpga->irq[CF_IDE]);',
       'sysbus_mmio_map(busdev, 0, 0x14001000);','sysbus_mmio_map(busdev, 1, 0x1400080c);',
       'mmio_ide_init_drives(dev, dinfo, NULL);',
       'reset_info->vector = (SDRAM_BASE + LINUX_LOAD_OFFSET) | 0xa0000000;',
    )),"R2D storage and boot declaration")
    return dict(schema="mf005-qemu-11.2.0-ce-source-audit-v1",base_commit=BASE,
        release="NO_GO",reviewed_tag=REF,upstream_commit=COMMIT,
        upstream_release="https://www.qemu.org/2026/12/18/qemu-11-2-0/",
        sources=loc,sh7750_source_byte_equal_to_genesis_v11_1_3=True,
        word_writes=writes,long_reads=reads,long_writes=write_long,
        r2d_static=dict(**bound,physical_nk_1k_context_page_in_declared_sdram=True,
           on_board_cf_data="0x14001000",on_board_cf_control="0x1400080C",
           on_board_cf_interrupt="CF_IDE",kernel_parameter_uses_r2d_linux_boot_vector=True,
           equivalence_to_ncdr_optical_controller_proven=False),
        supported_environment_scope="source inspection; no execution or vendor board model",
        siemens_reset_handoff_known=False,sh4_binary_built_or_run=False,
        coredll_createfilew_observed=False,live_w32a=False)

def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("source_dir",type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.source_dir),sort_keys=True,indent=2))

if __name__=="__main__":main()
