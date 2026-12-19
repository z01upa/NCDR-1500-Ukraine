"""Pin the exact R2D/SM501 source and separate 10.0.13 execution from 11.2 inspection."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re

MODELS = {
    "10.0.13": {
        "commit":"98f88efe8f07067667b8d9b1a5ce9551d34036c1",
        "hw/display/sm501.c":"7218f9c4907d3ae39e6a8b4c432e7c630afaa9568e26ee2b6664ae4552083464",
        "hw/sh4/r2d.c":"e67355e6f3dc82aa9435dd337c85ebf1222b2cc4f49aa46d3a6e4910abea45a7",
    },
    "11.2.0": {
        "commit":"88504569ca0b866453260fbc01f7990bbbf40b47",
        "hw/display/sm501.c":"b591683172d1a6abe4102ae91146e1f66b99ca1ca2abeba6a178ee33d32d6b1c".lower(),
        "hw/sh4/r2d.c":"8e39642dc3d9890863f07e986bfc128e28e4919f972976bab3fb95ba1961a752",
    },
}
BOUNDARY_PIN="e2ad277a331eefe8a5889de779b3ca9b2f879f6b7caef7361a598b58547468c1"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def need(ok, why):
    if not ok: raise ValueError(why)


def extract(code, begin, end):
    a=code.index(begin)
    return code[a:code.index(end,a)]


def check(src):
    tag=(src/"VERSION").read_text().strip()
    need(tag in MODELS,"source not pinned")
    meta=MODELS[tag]
    raw={}
    for path,pin in meta.items():
        if path=="commit": continue
        data=(src/path).read_bytes()
        need(sha(data)==pin,"source pin mismatch "+path)
        raw[path]=data.decode()
    chip=raw["hw/display/sm501.c"]
    board=raw["hw/sh4/r2d.c"]
    pins={
        "scanout_projection": sha(extract(chip,"static ram_addr_t get_fb_addr","/**").encode()),
        "rgb565_draw_line": sha(extract(chip,"static void draw_line16_32","static void draw_line32_32").encode()),
        "local_rectangle_fill": sha(extract(chip,"case 1: /* Rectangle Fill */","default:").encode()),
    }
    srcbit=("SM501_DC", "SM501_DC_CRT_CONTROL", "SM501_2D_ENGINE",
            "SM501_DC_CRT_FB_ADDR", "SM501_DC_CRT_H_TOT", "SM501_DC_CRT_V_TOT")
    defs={}
    for name in srcbit:
        m=re.search(rf"^#define\s+{name}\s+(0x[\da-fA-F]+)\s*$",chip,re.M)
        need(m,f"missing expected definition: {name}")
        defs[name]=hex(int(m.group(1),16))
    section=extract(board,'dev = qdev_new("sysbus-sm501")','/* onboard CF')
    mapped=re.findall(r"sysbus_mmio_map\(busdev, (\d), (0x[\da-f]+)\);",section)
    need(mapped==[("0","0x10000000"),("1","0x13e00000")],"wrong R2D framebuffer map")
    need("fpga = r2d_fpga_init(address_space_mem, 0x04000000, sh7750_irl" in board,
         "wrong historical R2D FPGA base")
    return tag,{"files":meta,"matching_leaf_pins":pins,"offsets":defs,
                "r2d_vram_physical":"0x10000000","r2d_mmio_physical":"0x13e00000",
                "r2d_fpga_physical":"0x04000000"}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline_boundary",type=Path)
    p.add_argument("sources",type=Path,nargs=2)
    a=p.parse_args()
    b=a.baseline_boundary.read_bytes()
    need(sha(b)==BOUNDARY_PIN,"alternate baseline differs")
    d=json.loads(b)
    need(d["stock_ddi_projected_physical_windows"]==[0x05000000,0x04000000],
         "stock DDI window witness changed")
    results=dict(check(s) for s in a.sources)
    need(results.keys()==MODELS.keys(),"two distinct pinned versions expected")
    need(results["10.0.13"]["matching_leaf_pins"]==results["11.2.0"]["matching_leaf_pins"],
         "selected behavior not carried across upstream releases")
    print(json.dumps(dict(releases=results,baseline_boundary_sha256=BOUNDARY_PIN,
                          stock_ddi_windows=d["stock_ddi_projected_physical_windows"],
                          executable_11_2_verified=False,source_only=True,
                          operand_model_target="R2D SM501",direct_stock_atlas_supported=False,
                          release="NO_GO"),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
