#!/usr/bin/env python3
"""R2D-only reset/ATAPI experiment. Never supplies a Windows CE service/status."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import os
import select
import struct
import subprocess
import tempfile
import time

ISO_SHA = "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"
ISO_LENGTH = 281_085_952
FIRST_LBA = 77809
SECTOR_BYTES = 2048
SECTORS = 7
DATA_BYTES = SECTORS * SECTOR_BYTES
MP0_SLICE_START = 736
MP0_SLICE_LEN = 12_740
BASE = 0x0C000000
MAGIC = 0x32443252
DONE = 0x21444E45
FIELD_NAMES = (
    "magic", "initial_status", "reset_signature", "packet_status", "packet_reason",
    "first_data_status", "data_reason", "data_phases", "bytes_received", "last_read_status",
    "final_reason", "error_register", "probe_result", "lba", "sectors_requested", "done_marker",
)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def output(*argv):
    return subprocess.check_output(argv, text=True).strip()


def firmware(prefix, work, start_lba):
    src = Path(__file__).with_name("emulation.S")
    paths = {suffix: work / (str(start_lba) + suffix)
             for suffix in [".o", ".elf", ".text", ".pflash"]}
    steps = [
        [prefix + "as", "-little", "--isa=sh4", "--defsym", f"START_LBA={start_lba}",
         str(src), "-o", str(paths[".o"])],
        [prefix + "ld", "-EL", "-Ttext=0xa0000000", "--entry=_start",
         str(paths[".o"]), "-o", str(paths[".elf"])],
        [prefix + "objcopy", "-O", "binary", "-j", ".text",
         str(paths[".elf"]), str(paths[".text"])],
    ]
    for command in steps:
        subprocess.run(command, check=True)
    code = paths[".text"].read_bytes()
    paths[".pflash"].write_bytes(code.ljust(16 * 1024 * 1024, b"\xff"))
    return paths[".pflash"], sha(code), len(code)


class QMP:
    def __init__(self, proc):
        self.reader = proc.stdout
        self.writer = proc.stdin
        self.buffer = b""
        greeting = self.receive()
        assert "QMP" in greeting
        self.do("qmp_capabilities")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.writer.close()
        self.reader.close()

    def receive(self):
        deadline = time.monotonic() + 10
        while b"\n" not in self.buffer:
            wait = max(0, deadline - time.monotonic())
            if not select.select([self.reader], [], [], wait)[0]:
                raise TimeoutError("QMP response timed out")
            data = os.read(self.reader.fileno(), 65536)
            if not data:
                raise RuntimeError("QMP closed")
            self.buffer += data
        line, self.buffer = self.buffer.split(b"\n", 1)
        return json.loads(line)

    def do(self, command, **arguments):
        req = {"execute": command}
        if arguments:
            req["arguments"] = arguments
        self.writer.write(json.dumps(req).encode() + b"\n")
        self.writer.flush()
        while True:
            resp = self.receive()
            if "return" in resp:
                return resp["return"]
            if "error" in resp:
                raise RuntimeError(f"{command}: {resp['error']}")

    def pc(self):
        registers = self.do("human-monitor-command", **{"command-line": "info registers"})
        match = re.search(r"\bPC\s*=\s*(?:0x)?([0-9a-f]+)", registers, re.IGNORECASE)
        if not match:
            raise RuntimeError(f"cannot identify CPU reset PC in:\n{registers}")
        return f"0x{int(match[1], 16):08x}"

    def dump(self, addr, size, to):
        self.do("pmemsave", val=addr, size=size, filename=str(to))
        data = to.read_bytes()
        assert len(data) == size
        return data


def run(qemu, bios_dir, iso, prefix, temp, start_lba):
    flash, code_hash, code_len = firmware(prefix, temp, start_lba)
    with tempfile.TemporaryDirectory(prefix="r2d-") as path:
        run_dir = Path(path)
        err, dump_file = (run_dir / n for n in ("errors", "sdram"))
        drive = "if=ide,index=0,media=cdrom"
        if iso:
            drive += ",format=raw,readonly=on,file=" + str(iso).replace(",", ",,")
        command = [qemu, "-M", "r2d", "-nodefaults", "-nic", "none",
                   "-display", "none", "-monitor", "none", "-serial", "none", "-S",
                   "-qmp", "stdio",
                   "-drive", f"if=pflash,index=0,format=raw,readonly=on,file={flash}",
                   "-drive", drive]
        if bios_dir:
            command += ["-L", str(bios_dir)]
        with err.open("wb") as log:
            p = subprocess.Popen(command, stdout=subprocess.PIPE, stdin=subprocess.PIPE, stderr=log)
        try:
            with QMP(p) as m:
                first_pc = m.pc()
                if first_pc != "0xa0000000":
                    raise AssertionError(f"did not start on bare R2D reset: {first_pc}")
                blocks = m.do("query-block")
                optical = next(x for x in blocks if x["device"] == "ide0-cd0")
                attached = optical.get("inserted") is not None
                attached_ro = optical.get("inserted", {}).get("ro")
                assert attached == bool(iso)
                if attached:
                    assert attached_ro is True
                m.do("cont")
                state = {}
                for i in range(180):
                    payload = m.dump(BASE, 64, dump_file)
                    state = dict(zip(FIELD_NAMES, struct.unpack("<16I", payload)))
                    if state["done_marker"] == DONE:
                        break
                    time.sleep(.02)
                if state["magic"] != MAGIC or state["done_marker"] != DONE:
                    raise TimeoutError(f"guest did not finish: {state!r}; PC {m.pc()}")
                m.do("stop")
                count = state["bytes_received"]
                assert 0 <= count <= DATA_BYTES and count % 2 == 0
                data = m.dump(BASE + 0x1000, count, dump_file) if count else b""
                stat = next(x for x in m.do("query-blockstats") if x["device"] == "ide0-cd0")
                counters = stat["stats"]
                assert counters["wr_bytes"] == 0
                result = {
                    "qmp_initial_reset_pc": first_pc,
                    "qmp_terminal_pc": m.pc(),
                    "qmp_optical_medium_inserted": attached,
                    "qmp_optical_readonly": attached_ro,
                    "qmp_optical_read_bytes": counters["rd_bytes"],
                    "qmp_optical_write_bytes": counters["wr_bytes"],
                    "author_flash_code_sha256": code_hash,
                    "author_flash_code_bytes": code_len,
                    "guest_register_observations": state,
                    "guest_data_sha256": sha(data) if data else None,
                }
                return result, data
        except (AssertionError, RuntimeError, TimeoutError) as exc:
            raise RuntimeError(f"{exc}; QEMU stderr: {err.read_text()}") from exc
        finally:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("iso", type=Path, help="exact private CD_7184 ISO; never copied or modified")
    parser.add_argument("--qemu", default="qemu-system-sh4")
    parser.add_argument("--qemu-data", type=Path)
    parser.add_argument("--binutils-prefix", default="sh4-linux-gnu-")
    args = parser.parse_args()
    iso = args.iso.resolve()
    def file_pin():
        with iso.open("rb") as fp:
            return hashlib.file_digest(fp, "sha256").hexdigest()
    if iso.stat().st_size != ISO_LENGTH or file_pin() != ISO_SHA:
        parser.error("wrong medium: exact CD_7184 bytes required, never CD_7190")
    with iso.open("rb") as fp, tempfile.TemporaryDirectory(prefix="emu-r2d-") as path:
        work = Path(path)
        state, got = run(args.qemu, args.qemu_data, iso, args.binutils_prefix, work, FIRST_LBA)
        negative, blank = run(args.qemu, args.qemu_data, None, args.binutils_prefix, work, FIRST_LBA)
        shifted, got_shift = run(
            args.qemu, args.qemu_data, iso, args.binutils_prefix, work, FIRST_LBA+1)
        fp.seek(FIRST_LBA * SECTOR_BYTES)
        expected = fp.read(DATA_BYTES)
        fp.seek((FIRST_LBA+1) * SECTOR_BYTES)
        expected_shift = fp.read(DATA_BYTES)
    s = state["guest_register_observations"]
    empty = negative["guest_register_observations"]
    assert len(got) == DATA_BYTES
    assert got == expected and got_shift == expected_shift and got_shift != got
    assert s["probe_result"] == 1 and s["last_read_status"] & 0x89 == 0
    assert s["final_reason"] == 3 and s["data_reason"] == 2 and s["packet_reason"] == 1
    assert not blank and empty["probe_result"] == 3 and empty["last_read_status"] & 1
    assert empty["error_register"] >> 4 == 2
    assert state["qmp_optical_read_bytes"] >= DATA_BYTES
    assert negative["qmp_optical_read_bytes"] == 0
    assert file_pin() == ISO_SHA
    subrange = got[MP0_SLICE_START:MP0_SLICE_START+MP0_SLICE_LEN]
    independent_subrange = expected[MP0_SLICE_START:MP0_SLICE_START+MP0_SLICE_LEN]
    assert subrange == independent_subrange
    result = {
        "experiment_kind": "author bare-metal R2D ATAPI driver; no Windows CE or provider",
        "qemu_version": output(args.qemu, "--version").splitlines()[0],
        "qemu_machine_help": output(args.qemu, "-machine", "help").splitlines()[1:],
        "binutils_version": output(args.binutils_prefix + "as", "--version").splitlines()[0],
        "iso_sha256_before_and_after": ISO_SHA,
        "positive": state,
        "no_media_negative": negative,
        "wrong_range_negative": shifted,
        "positive_matches_independent_read": got == expected,
        "wrong_range_matches_adjacent_read_only": got_shift == expected_shift and got_shift != expected,
        "independent_whole_window_sha256": sha(expected),
        "mp0_p80_subrange_in_window": [MP0_SLICE_START, MP0_SLICE_LEN],
        "mp0_p80_subrange_sha256": sha(subrange),
        "independent_mp0_p80_subrange_sha256": sha(independent_subrange),
    }
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
