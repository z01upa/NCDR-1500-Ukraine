"""Read-only source check for a pinned QEMU SH-4 platform; never runs firmware."""
from hashlib import sha256
from pathlib import Path
import argparse
import json
import re

PINS = {
    "hw/sh4/r2d.c": "e32a5abffe135b23e2857b02ccb6cf0db9b70f8986fe5ccfaea0a34fb28b6f88",
    "hw/sh4/meson.build": "f0594915508ccfbba5bfacd02c568bdb971621669393fada015ab137c7bba4ff",
    "hw/ide/mmio.c": "e224adf6a11d3fcc05f02b7c55aa9378363fc4f74dcf5d825e1bb2259de26872",
    "linux-user/sh4/cpu_loop.c": "7f99667345abbb17b757dcbb0436a8b78e6fdd105c7c2863df7a0ba248651cbb",
}
H21_CE = {
    "virtual_publication_page": 0x5800,
    "physical_publication_page": 0x0D4F1800,
    "window_size": 1024,
    "current_thread_virtual": 0x5808,
    "current_process_virtual": 0x580C,
}


def need(ok, text):
    if not ok:
        raise ValueError(text)


def checked_source(path, pin):
    raw = path.read_bytes()
    need(sha256(raw).hexdigest() == pin, f"upstream source mismatch: {path.name}")
    return raw.decode()


def source_number(src, name):
    m = re.search(r"(?m)^#define\s+" + re.escape(name) + r"\s+(0x[\da-fA-F]+)\b", src)
    need(m is not None, f"missing {name}")
    return int(m.group(1), 16)


def locations(src, *keys):
    result = {}
    for fragment in keys:
        loc = [i for i, line in enumerate(src.splitlines(), 1) if fragment in line]
        need(len(loc) == 1, f"source witness not unique: {fragment}")
        result[fragment] = loc[0]
    return result


def audit(root):
    files = {name: checked_source(root / name, pin) for name, pin in PINS.items()}
    machine = files["hw/sh4/r2d.c"]
    # The physical-address containment is a necessary condition only. The
    # reproduced H21 evidence is static and does not say NK has populated it.
    low = source_number(machine, "SDRAM_BASE")
    high = low + source_number(machine, "SDRAM_SIZE")
    kernel = (low + source_number(machine, "LINUX_LOAD_OFFSET")) | 0xA0000000
    page = H21_CE["physical_publication_page"]
    contained = low <= page and page + H21_CE["window_size"] <= high
    need(contained, "unexpected R2D SDRAM/publication-page comparison")
    witnesses = locations(
        machine,
        'memory_region_add_subregion(address_space_mem, SDRAM_BASE',
        'sysbus_mmio_map(busdev, 0, 0x14001000)',
        'sysbus_mmio_map(busdev, 1, 0x1400080c)',
        'sysbus_connect_irq(busdev, 0, irq[CF_IDE])',
        'mmio_ide_init_drives(dev, dinfo, NULL)',
        'mc->default_cpu_type = TYPE_SH7751R_CPU',
        'reset_info->vector = env->pc;',
        'reset_info->vector = (SDRAM_BASE + LINUX_LOAD_OFFSET)',
        'SH7750_BCR1, 1 << 3',
        'SH7750_BCR2, 3 << (3 * 2)',
    )
    mmio = locations(files["hw/ide/mmio.c"], "ide_bus_create_drive(&s->bus, 0, hd0);")
    user = locations(files["linux-user/sh4/cpu_loop.c"], "ret = do_syscall(env,")
    # Scoped to the build definition pinned above, not all historical forks.
    meson = locations(files["hw/sh4/meson.build"], "files('r2d.c')")
    return {
        "scope": "source-level applicability, not a QEMU or Windows CE run",
        "qemu_ref": "v9.2.0",
        "source_sha256": PINS,
        "r2d": {
            "sdram_physical": [f"0x{low:08x}", f"0x{high:08x} (exclusive)"],
            "covers_h21_static_nk_published_page": contained,
            "h21_page_actually_published_by_r2d": "not tested",
            "linux_kernel_option_reset_vector": f"0x{kernel:08x}",
            "linux_kernel_option_has_host_bcr1_bcr2_preinit": True,
            "ide_mmio": ["0x14001000", "0x1400080c"],
            "ide_irq_route": "R2D FPGA CF_IDE",
            "stock_siemens_ata1_equivalence_established": False,
            "source_lines": witnesses,
        },
        "source_lines_mmio_ide": mmio,
        "source_lines_linux_user_syscall": user,
        "source_lines_machine_build": meson,
        "physical_ram_containment_disproves_simple_r2d_page_range_exclusion": True,
        "g3_to_g6_native_session_executed": False,
        "release": "NO_GO",
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("qemu_source_root", type=Path)
    args = p.parse_args()
    print(json.dumps(audit(args.qemu_source_root), indent=2, sort_keys=True))
