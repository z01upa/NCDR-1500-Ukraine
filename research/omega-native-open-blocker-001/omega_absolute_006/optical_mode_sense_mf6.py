"""Unchanged stock packet construction + separate upstream ATAPI C leaf test.

This is not an ATA transaction, QEMU system runtime, optical mount, or CE run.
The tiny C harness records what the exact selected upstream leaf asks to emit.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

STOCK_PINS = {
    "cdfs.dll": "b0587883ebb45028a9fc535a1d4caa1f9bc83c080b1771cd226e12d86929646d",
    "atapi.dll": "a52650c741db321e77d92e654d4542a52719c145b3879fae8b73174cc88a808d",
}
VM_PIN = "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
SH4_ROM_PIN = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
UPSTREAM = "98f88efe8f07067667b8d9b1a5ce9551d34036c1"
UPSTREAM_PINS = {
    "hw/ide/atapi.c": "5d968e8c62877d8f0263a53bdcd8557e4ce1cd799a3f7bb95b1e1b3e0720d62e",
    "include/scsi/constants.h": "58ed8e6c2e97d7ce2cf5d401a1547ce0c7a4d5142c3bf38db73003afcd14a9e0",
}
UPSTREAM_112 = "88504569ca0b866453260fbc01f7990bbbf40b47"
UPSTREAM_112_PINS = {
    "hw/ide/atapi.c": "1d181e85fbdc07eca02912ddf98c836bc556131d6021429baeaa11763203069f",
    "include/scsi/constants.h": "bc53381c93a6589e1afbf8e62929701920743a38e01325badd64136e85c676a4",
}
UPSTREAM_IDE_PINS = {
    "10.0.13": "d030c39f94c77b6408479bcdc64c7a61bc7abc47ff8fb4b0ff57953fb428e338",
    "11.2.0": "edf61789b847b3da2ee48cb6e62769d0df6b15fb9cd893a29cbb0994978f7777",
}
BASE = 0x921000
COUNT = 0x92B8CC


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def static_abi(sections):
    """No opcode scans for patterns: check the pinned callsites and jump tables."""
    from pypcode import Context
    cx = Context("SuperH4:LE:32:default")
    b = sections["cdfs.dll"]
    base = 0x871000
    a = sections["atapi.dll"]

    def string(raw, start, extent, origin):
        return raw[start-origin:start-origin+extent].decode("utf-16le").split("\0",1)[0]

    def d_at(pc, origin=base, raw=b):
        item = cx.disassemble(raw[pc-origin:pc-origin+2], pc,
                              max_instructions=1).instructions[0]
        r = {"pc":hex(pc), "instruction":item.mnem + " " + item.body}
        word, = struct.unpack_from("<H",raw,pc-origin)
        if word >> 12 == 13:
            at = ((pc+4)&~3)+4*(word&255)
            r["long_literal"] = hex(struct.unpack_from("<I",raw,at-origin)[0])
        return r

    # CDFS selects a readiness/medium classification before recording
    # normal path lookup. Early exits and reinitialization are not run.
    cdfs_call = [d_at(pc) for pc in (0x87364E,0x873650,0x873656,0x87366C,0x873672,
                                    0x873678,0x87367A,0x873680,0x873682,0x873690)]
    need(string(b,0x8712A8,30,base)=="ATA1:", "wrong stock drive name")
    need(cdfs_call[7]["instruction"]=="mov #0xd,r5" and
         cdfs_call[8]["instruction"]=="jsr @r0" and
         cdfs_call[3]["long_literal"]=="0x874a4c", "wrong CDFS request")
    ioctl = 13
    idx = ioctl - 1
    debug_branch = 0x926D34+a[(0x926D34-BASE)+idx]
    branch = 0x926E5C+struct.unpack_from("<h",a,0x926E5C-BASE+2*idx)[0]
    need((debug_branch,branch)==(0x926D94,0x92728A),"wrong OEM ioctl branches")
    note, _ = [d_at(p,BASE,a) for p in (debug_branch, branch)]
    need("MODE_SENSE" in string(a,int(note["long_literal"],16),90,BASE),
         "stock log identity not MODE_SENSE")
    target = d_at(0x92728E,BASE,a)
    need(target["long_literal"]=="0x9286d0","stock ioctl leaf changed")

    c = [d_at(pc,BASE,a) for pc in (0x928D38,0x928D3A,0x928D44,0x928D46,0x928D4A,0x928D54)]
    need(c[0]["instruction"]=="mov #0xc,r2" and c[-1]["instruction"]=="mov.w r3,@r1",
         "stock physical packet transmit path changed")
    mount = [d_at(pc) for pc in (0x8738EE,0x8738F2,0x8738FA,0x87391A)]
    need(mount[0]["long_literal"]=="0x87362c" and
         mount[-1]["instruction"]=="mov #0x1,r0", "CDFS mount call/result anchor changed")
    # Compare actual upstream response byte 2 against the stock medium-type
    # dispatch, statically. Never inject one response into the OEM CDFS.
    classify = [d_at(pc) for pc in (0x873690,0x873694,0x873698,0x8736AC,
                                    0x8736AE,0x8736B0,0x8736EC,0x873706)]
    need(classify[1]["instruction"]=="mov #0x7,r2" and
         classify[3]["instruction"]=="mov #0x71,r1", "stock classification changed")
    return dict(cdfs_drive="ATA1:",cdfs_io_control=ioctl,atapi_packet_body=target,
                atapi_ioctl_dispatch=hex(branch),stock_cdfs_callsite=cdfs_call,
                stock_six_word_pio_loop=c, stock_mount_call_and_constant_return=mount,
                stock_medium_type_classifier=classify,
                stock_classifier_70="ordinary unknown branch, not data medium",
                registers_live=False,driver_handle_observed=False)


def stock_packets(vm_file, text):
    from importlib.metadata import version
    need(version("pypcode") == "3.3.3", "pinned tracer version required")
    need(sha(vm_file.read_bytes()) == VM_PIN, "not pinned VM")
    sys.path.insert(0,str(vm_file.parent))
    from s4_field_291 import VM, STACK

    class Scratch(VM):
        active = False
        def put(self,a,data):
            if self.active:
                need((STACK-0x480<=a and a+len(data)<=STACK+0x40) or
                     (a==COUNT and len(data)==4),"stock packet writes outside observed scratch")
            return super().put(a,data)

    spec = (
        # MODE SENSE enters only the argument construction after the logger's
        # real MMIO read; no fake status is used for that omitted operation.
        ("mode_sense", 0x9286FA, 0x928726, {"r8":0,"r11":COUNT,"r14":STACK+20}, 16),
        ("test_unit_ready",0x927A18,0x927A48,{"r4":0,"r5":0},0),
        ("request_sense",0x927E0C,0x927E56,{"r4":0,"r5":0},18),
    )
    out = {}
    for name,start,jsr,abi,want_bytes in spec:
        cpu = Scratch(text)
        cpu.base = BASE
        writes = []
        cpu.run(b"",entry=start,allowed=(start,jsr+2),budget=100,stop_at=0x928BC8,
                abi=abi,setup=lambda v:setattr(v,"active",True),
                watch=((COUNT,COUNT+4,"request_bytes"),),observer=writes.append)
        regs=cpu.regs()
        want = {"mode_sense":bytes.fromhex("5a0000000000000010000000"),
                "test_unit_ready":bytes(12),
                "request_sense":bytes.fromhex("030000001200000000000000")}[name]
        pkt=cpu.read(regs["r5"],12)
        need(pkt==want, f"unexpected packet generated for {name}: {pkt.hex()}")
        count=int.from_bytes(cpu.read(COUNT,4),"little")
        need(count==want_bytes and len(writes)==1 and writes[0]["kind"]=="WRITE" and cpu.pc==jsr,
             "wrong stopped stock request preparation")
        out[name]=dict(entry=hex(start),last_callsite=hex(jsr),stop_before=hex(0x928BC8),
                       packet_hex=pkt.hex(),expected_reply_bytes=count,steps=cpu.steps,
                       issued_to_device=False, hardware_returns_substituted=False)
    return out


C_WRAPPER_HEAD = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct IDEState {
    bool tray_locked;
    int kind, s_key, asc, size;
    uint8_t *buf;
} IDEState;
static void stw_be_p(uint8_t *p, unsigned n) {
    p[0] = n >> 8;
    p[1] = n & 255;
}
static unsigned lduw_be_p(const uint8_t *p) {
    return ((unsigned)p[0] << 8) | p[1];
}
static void ide_atapi_cmd_error(IDEState *s, int key, int asc) {
    assert(!s->kind);
    s->kind = 1; s->s_key = key; s->asc = asc;
}
static void ide_atapi_cmd_reply(IDEState *s, int len, int max_len) {
    assert(!s->kind && len >= 0 && len <= 64 && max_len >= 0);
    s->kind = 2; s->size = len < max_len ? len : max_len;
}
"""
C_WRAPPER_TAIL = r"""
int main(int argc, char **argv) {
    assert(argc == 2 && strlen(argv[1]) == 24);
    uint8_t input[64] = {0};
    for (int i = 0; i < 12; i++) {
        char two[3] = {argv[1][i*2], argv[1][i*2 + 1], 0};
        char *end;
        unsigned n = strtoul(two, &end, 16);
        assert(end == two + 2 && n <= 255);
        input[i] = n;
    }
    IDEState s = {.buf = input};
    cmd_mode_sense(&s, input);
    if (s.kind == 1) printf("{\"callback\":\"error\",\"sense_key\":%d,\"asc\":%d}\n",s.s_key,s.asc);
    else if (s.kind == 2) {
        printf("{\"callback\":\"reply\",\"bytes\":%d,\"response_hex\":\"",s.size);
        for (int i = 0; i < s.size; i++) printf("%02x",input[i]);
        puts("\"}");
    } else abort();
    return 0;
}
"""


def qemu_leaf(source, mode_hex, cc):
    release = (source/"VERSION").read_text().strip()
    need(release in UPSTREAM_IDE_PINS,"unpinned emulator version")
    upstream, pins = ((UPSTREAM, UPSTREAM_PINS) if release=="10.0.13" else
                      (UPSTREAM_112, UPSTREAM_112_PINS))
    raw = {}
    for rel, pin in pins.items():
        data = (source/rel).read_bytes()
        need(sha(data)==pin,"unpinned upstream ATAPI source or constants")
        raw[rel] = data.decode()
    internal = (source/"hw/ide/ide-internal.h").read_text()
    need(sha(internal.encode()) == UPSTREAM_IDE_PINS[release],"unpinned upstream IDE constants")
    content = raw["hw/ide/atapi.c"]
    start = content.index("static void cmd_mode_sense(IDEState *s, uint8_t *buf)")
    stop = content.index("\nstatic void cmd_test_unit_ready",start)
    leaf = content[start:stop]
    need(re.search(r"\[\s*0x5a\s*\]\s*=\s*\{\s*cmd_mode_sense",content),
         "function not dispatched by upstream opcode 0x5a")
    set_ = ("MODE_PAGE_R_W_ERROR","MODE_PAGE_AUDIO_CTL","MODE_PAGE_CAPABILITIES",
            "ILLEGAL_REQUEST","ASC_INV_FIELD_IN_CMD_PACKET","ASC_SAVING_PARAMETERS_NOT_SUPPORTED")
    constants = {}
    for name in set_:
        definitions = re.findall(rf"^#define\s+{name}\s+(0x[0-9a-f]+)\b",
                                 internal+"\n"+raw["include/scsi/constants.h"],re.I|re.M)
        need(len(definitions)==1,"missing upstream constant")
        constants[name]=int(definitions[0],16)
    defines = "".join(f"#define {k} {v}\n" for k,v in constants.items())
    with tempfile.TemporaryDirectory(prefix="mf6-mode-leaf-") as tmp:
        work = Path(tmp)
        src = work/"mode_sense_leaf.c"
        program = work/"mode_sense_leaf"
        src.write_text(C_WRAPPER_HEAD + defines + leaf + C_WRAPPER_TAIL)
        subprocess.run([cc,"-std=c11","-Wall","-Wextra","-Werror","-O2","-o",str(program),str(src)],
                       check=True,capture_output=True,timeout=15)
        controls = (
            ("stock_exact_current_page_zero",None,None),
            ("supported_error_recovery_current",constants["MODE_PAGE_R_W_ERROR"],None),
            ("supported_capabilities_current_short",constants["MODE_PAGE_CAPABILITIES"],None),
            ("supported_capabilities_full_length",constants["MODE_PAGE_CAPABILITIES"],30),
            ("unsupported_saved_error_recovery",0xC0|constants["MODE_PAGE_R_W_ERROR"],None),
        )
        results = {}
        for label, ctl_pg, allocation in controls:
            pkt = bytearray.fromhex(mode_hex)
            if ctl_pg is not None:
                pkt[2] = ctl_pg
            if allocation is not None:
                pkt[7:9] = allocation.to_bytes(2,"big")
            verdict=json.loads(subprocess.check_output([str(program),pkt.hex()],timeout=5))
            results[label]={"cdb_hex":pkt.hex(),**verdict}
    need(results["stock_exact_current_page_zero"]["callback"]=="error" and
         results["stock_exact_current_page_zero"]["sense_key"]==5 and
         results["stock_exact_current_page_zero"]["asc"]==0x24,
         "upstream does not reproduce the expected exact incompatibility")
    need(results["supported_error_recovery_current"]["callback"]=="reply" and
         results["supported_error_recovery_current"]["bytes"]==16 and
         results["supported_capabilities_current_short"]["bytes"]==16 and
         results["supported_capabilities_full_length"]["bytes"]==30 and
         results["unsupported_saved_error_recovery"]["asc"]==0x39,
         "positive/negative/short allocation controls disagreed")
    return dict(upstream_git=upstream,version=release,opcode=0x5A,source_path="hw/ide/atapi.c",
                leaf_source_sha256=sha(leaf.encode()),source_pins=pins,
                ide_header_sha256=sha(internal.encode()),constants=constants,cases=results,
                check="executed exact C leaf, callback recorder only; no QEMU guest/backend run")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("repo",type=Path)
    p.add_argument("decoded",type=Path)
    p.add_argument("modules",type=Path)
    p.add_argument("qemu_source",type=Path,nargs="+")
    p.add_argument("--cc",default="cc")
    a=p.parse_args()
    need(sha((a.decoded/"addressed_image.bin").read_bytes())==SH4_ROM_PIN,"wrong stock ROM")
    sections={}
    for module,pin in STOCK_PINS.items():
        b=(a.modules/module/"section_0.bin").read_bytes()
        need(sha(b)==pin,"wrong stock module section")
        sections[module]=b
    packets=stock_packets(a.repo/"research/omega-native-open-blocker-001/one_road/s4_field_291.py",
                          sections["atapi.dll"])
    leaves = {}
    for source in a.qemu_source:
        q = qemu_leaf(source,packets["mode_sense"]["packet_hex"],a.cc)
        need(q["version"] not in leaves,"duplicate release")
        leaves[q["version"]] = q
    if len(leaves) == 2:
        need(leaves["10.0.13"]["cases"] == leaves["11.2.0"]["cases"] and
             leaves["10.0.13"]["leaf_source_sha256"] == leaves["11.2.0"]["leaf_source_sha256"],
             "releases differ; don't silently combine")
    for q in leaves.values():
        # In the isolated upstream positive cases only; physically this
        # byte still has to come from a real controller in a shared session.
        need(all(bytes.fromhex(row["response_hex"])[2]==0x70 for row in q["cases"].values()
                 if row["callback"]=="reply"), "unexpected upstream medium-type byte")
    rec=dict(scope=__doc__.strip(),stock_section_sha256=STOCK_PINS,rom_sha256=SH4_ROM_PIN,
             vm_sha256=VM_PIN,static_abi=static_abi(sections),stock_native_packets=packets,
             qemu_c_leaves=leaves,
             live_ce=False,native_cdfs_mount=False,genuine_handle=False,release="NO_GO")
    print(json.dumps(rec,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
