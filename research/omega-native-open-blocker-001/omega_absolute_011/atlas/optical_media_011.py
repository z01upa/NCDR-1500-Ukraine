"""Read-only standards-based ATAPI observation on pinned QEMU R2D.

The CPU remains at reset. No command is sent to Siemens software and no
device or guest is modified. This is not FILESYS, a CDFS mount or firmware.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from hashlib import file_digest, sha256
import importlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

BASE = "8f8da17b0b6a5df0e9b2c189e4860fc991714601"
TREE = "research/omega-native-open-blocker-001"
BNL = "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"
BYTES = 281_085_952
SECTOR = 2048
BLOCKS = BYTES // SECTOR
QEMU = "ed81093a5dd25410ee2afbeb39dd6ace2699752316879383835c2b5eb2afeecd"
STATUS = "BLOCKER 001 / NO_GO"
HELPERS = (
    "omega_absolute_010/atlas-storage/atlas_pipeline_010.py",
    "omega_absolute_010/atlas-storage/optical_extent_010.py",
    "omega_absolute_010/atlas-storage/native_polygon_010.py",
    "omega_absolute_009/atlas/stock_shared_plane_mf9.py",
    "omega_absolute_009/atlas/stock_offscreen_line_mf9.py",
    "omega_absolute_009/atlas/native_graphics_init_mf9.py",
    "omega_absolute_008/atlas/stock_fea_polygon_mf8.py",
    "omega_absolute_008/atlas/stock_polygon_mf8.py",
    "omega_absolute_008/system-storage/qemu_atapi_matrix_008.py",
    "omega_absolute_007/emulation/r2d_optical_lifecycle_mf7.py",
    "omega_absolute_007/emulation/r2d_video_mf7.py",
    "genesis_002/emulation.py",
    "genesis_001/native_physical.py",
    "genesis_001/physical_witness.py",
    "h22_process/author_bitstream.py",
    "h13_factory/cell_open.py",
    "h13_factory/map_open.py",
    "h14b_factory/taxonomy.py",
    "omega_absolute_005/atlas_fea_paths_mf5.py",
    "omega_absolute_005/atlas_fea_text_mf5.py",
    "omega_absolute_005/fea_vector_mf5.py",
    "map_factory_003/native_atlas_mf3.py",
    "map_factory_004/atlas_graph_lane_mf4.py",
    "omega_absolute_006/fea_verify_mf6.py",
    "one_road/s4_field_291.py",
)


def need(test, message):
    if not test:
        raise ValueError(message)


def hx(raw):
    return sha256(raw).hexdigest()


def sha(path):
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def plain(path):
    need(not path.is_symlink() and path.is_file(), "input must be a plain file")
    return path.resolve(strict=True)


def stage_for(repo):
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), *args])
    need(git("rev-parse", "HEAD").decode().strip() == BASE, "wrong OMEGA 010 base")
    stage = repo.resolve() / TREE
    for name in HELPERS:
        need(plain(stage/name).read_bytes() == git("show", f"{BASE}:{TREE}/{name}"),
             "changed baseline dependency: "+name)
    for name in ("omega_absolute_010/atlas-storage", "omega_absolute_008/system-storage",
                 "omega_absolute_007/emulation"):
        sys.path.insert(0, str(stage/name))
    return stage


def check_media(original):
    original = plain(original)
    need(original.stat().st_size == BYTES and sha(original) == BNL, "wrong exact original CD_7184")
    return original


def be16(data, offset=0):
    return int.from_bytes(data[offset:offset+2], "big")


def configuration(raw):
    need(len(raw) >= 12 and int.from_bytes(raw[:4], "big")+4 == len(raw)
         and raw[4:6] == b"\0\0" and raw[8:10] == b"\0\0"
         and raw[11]+12 == len(raw) and raw[11] % 4 == 0,
         "malformed configuration profile list")
    listed = tuple((code, bool(flags&1)) for code, flags, reserved in struct.iter_unpack(">HBB", raw[12:])
                   if flags&~1==0 and reserved==0)
    current = be16(raw,6)
    need(len(listed)*4 == len(raw)-12 and {k for k,f in listed} == {8,16}
         and tuple(k for k,f in listed if f) == ((current,) if current else ()),
         "configuration current-profile indicator")
    return dict(current_profile=current, profile_descriptors=[list(x) for x in listed])


def media_event(raw):
    need(len(raw) == 8 and be16(raw)+4 == 8 and raw[2] == 4 and raw[3]&16
         and raw[4] <= 4 and not raw[5]&~3 and raw[6] <= raw[7], "malformed polled media event")
    # MMC length is measured from byte 2, not from the end of the
    # four-byte event header. Keep the two observations explicitly separate.
    return dict(event_code=raw[4], tray_open=bool(raw[5]&1), media_present=bool(raw[5]&2),
                claimed_length_field=be16(raw), actual_bytes_after_length=len(raw)-2,
                strict_mmc_length_matches=(be16(raw)==len(raw)-2))


def toc(raw, *, msf=False):
    need(len(raw) == 20 and be16(raw)+2 == 20 and raw[2:4] == b"\x01\x01"
         and raw[6] == 1 and raw[14] == 0xAA and raw[5]&4 and raw[13]&4,
         "not a one-data-track QEMU TOC")
    def lba(at):
        if not msf:
            return int.from_bytes(raw[at:at+4], "big")
        zero,m,s,f=raw[at:at+4]
        need(zero==0 and s<60 and f<75,"invalid binary MSF")
        return (m*60+s)*75+f-150
    return dict(track1_lba=lba(8),leadout_lba=lba(16),block=SECTOR)


class Device:
    def __init__(self, q, mon, lib, mode, pc, original, file):
        self.q, self.mon, self.lib, self.mode = q, mon, lib, mode
        self.pc, self.original, self.file = pc, original, file
        self.reads = []
        self.node = self.info()["qdev"]
        self.status = []

    def info(self):
        return next(row for row in self.mon.do("query-block") if row["device"]=="ide0-cd0")

    def observed(self, cdb, cap, *, ok):
        return self.mode.run_command(self.q, cdb, cap, success=ok)

    def inquire(self):
        r,raw=self.observed(self.mode.cdb(0x12,alloc=36,alloc_at=3),36,ok=True)
        need(len(raw)==36 and raw[0]&31==5 and raw[1]&128,
             "not a removable multimedia optical device")
        return dict(peripheral=raw[0]&31,removable=True,execution=self.mode.evidence(r,raw))

    def event(self):
        r,raw=self.observed(self.mode.cdb(0x4A,((1,1),(4,16)),alloc=8),8,ok=True)
        return dict(execution=self.mode.evidence(r,raw),**media_event(raw))

    def step(self, name, *, opened, inserted):
        info = self.info()
        need(bool(info.get("tray_open")) is opened and bool(info.get("inserted")) is inserted
             and (not inserted or info["inserted"]["ro"] is True),
             "unexpected virtual tray/backend status")
        def request(op, size, success, *, header=()):
            return self.observed(self.mode.cdb(op,header,alloc=size),size,ok=success)
        events=[self.event(),self.event()]
        need(all(x["tray_open"] is opened and x["media_present"] is inserted for x in events),
             "polled notification disagrees with backend state")
        ready = []
        for _ in range(5):
            r,b=self.q.command(bytes(12),0)
            need(not b,"TUR returned invented bytes")
            if not r["status"]&1:
                need(inserted and not opened,"no-medium tray reports ready")
                ready.append(dict(execution=r))
                break
            s=self.lib.sense(self.q)
            key=(s["key"],s["asc"],s["ascq"])
            ready.append(dict(execution=r,sense=s))
            if not inserted:
                need(key==(2,0x3A,0),"unrecognized genuine not-ready reason")
                break
            need(name.startswith("same original") and key in ((2,0x3A,0),(6,0x28,0)),
                 "unexpected pre-ready state on inserted medium: "+str(key))
        else:
            raise ValueError("test unit did not become ready")
        cf,raw=request(0x46,32,True)
        conf=configuration(raw)
        need(conf["current_profile"]==(8 if inserted else 0), "wrong reported CD-ROM profile")
        # A matching drive state must not be inferred from the legacy header.
        r,legacy=self.observed(self.mode.mode(1,alloc=16),16,ok=True)
        p1=self.mode.decode_mode(legacy)
        r2,legacy2=self.observed(self.mode.mode(0x2A,alloc=30),30,ok=True)
        p2=self.mode.decode_mode(legacy2)
        need(p1["medium_type"]==p2["medium_type"]==0x70,"pinned legacy medium byte changed")
        row=dict(name=name,backend_tray_open=opened,backend_inserted=inserted,
                 get_configuration=dict(execution=self.mode.evidence(cf,raw),**conf),event_polls=events,
                 test_unit_ready=ready,mode_sense_01=dict(execution=self.mode.evidence(r,legacy),medium_type=p1["medium_type"]),
                 mode_sense_2a=dict(execution=self.mode.evidence(r2,legacy2),medium_type=p2["medium_type"]))
        if inserted:
            cr,cb=self.observed(self.mode.cdb(0x25),8,ok=True)
            need(cb==struct.pack(">II",BLOCKS-1,SECTOR),"exact original capacity")
            past={}
            for name2,msf in (("lba",False),("msf",True)):
                tr,td=request(0x43,20,True,header=((1,2 if msf else 0),))
                dd=toc(td,msf=msf)
                need(dd["track1_lba"]==0 and dd["leadout_lba"]==BLOCKS,"TOC/capacity disagreement")
                past[name2]=dict(execution=self.mode.evidence(tr,td),**dd)
            row["capacity"]=dict(execution=self.mode.evidence(cr,cb),last_lba=BLOCKS-1,block_size=SECTOR)
            row["toc"]=past
        else:
            cr,cb=self.observed(self.mode.cdb(0x25),8,ok=False)
            s=self.lib.sense(self.q)
            need(not cb and (s["key"],s["asc"],s["ascq"])==(2,0x3A,0),
                 "empty capacity returned unexpected result")
            row["capacity"]=dict(execution=cr,sense=s)
        self.status.append(row)
        return row

    def read(self,lba,blocks,label,*,cd=False):
        need(16<=lba<BLOCKS and 1<=blocks<=18 and lba+blocks<=BLOCKS,"bounded read-only PIO interval")
        cdb=self.mode.read_cd(lba,blocks) if cd else self.lib.read_command(lba,blocks)
        result,raw=self.observed(cdb,blocks*SECTOR,ok=True)
        self.file.seek(lba*SECTOR)
        need(len(raw)==blocks*SECTOR and raw==self.file.read(blocks*SECTOR),
             "actual bytes differ from independent file read")
        self.reads.append(dict(label=label,lba=lba,blocks=blocks,atapi=self.mode.evidence(result,raw)))
        return raw

    def cycle(self):
        initial=self.step("initial",opened=False,inserted=True)
        r00,raw=self.observed(self.mode.mode(0,alloc=16),16,ok=False)
        s00=self.mode.run_sense(self.q,self.lib,0x24)
        need(not raw,"vendor page 00 unexpectedly returned payload")
        before=self.read(16,1,"PVD before removal (+READ CD comparison)")
        need(before==self.read(16,1,"PVD before removal / READ CD",cd=True)
             and before[:7]==b"\x01CD001\x01","not the exact primary volume descriptor")
        self.mon.do("blockdev-open-tray",id=self.node)
        self.mon.do("blockdev-remove-medium",id=self.node)
        self.step("open and empty",opened=True,inserted=False)
        fail,raw=self.observed(self.lib.read_command(16,1),SECTOR,ok=False)
        sf=self.lib.sense(self.q)
        need(not raw and (sf["key"],sf["asc"],sf["ascq"])==(2,0x3A,0),"eject did not prevent READ(10)")
        self.mon.do("blockdev-close-tray",id=self.node)
        self.step("closed and empty",opened=False,inserted=False)
        self.mon.do("blockdev-change-medium",id=self.node,filename=str(self.original),format="raw",
                    **{"read-only-mode":"read-only"})
        after=self.step("same original reinserted read-only",opened=False,inserted=True)
        need([(r["sense"]["key"],r["sense"]["asc"],r["sense"]["ascq"])
              for r in after["test_unit_ready"] if "sense" in r]==[(2,0x3A,0),(6,0x28,0)],
             "reintroduced drive attention progression changed")
        need(before==self.read(16,1,"PVD after reinsertion")
             and initial["capacity"]["execution"]["sha256"]==after["capacity"]["execution"]["sha256"]
             and initial["toc"]==after["toc"], "original references changed after reinsert")
        # Same code in four mutually distinguishable states cannot represent the tray.
        need(len({x["mode_sense_01"]["execution"]["sha256"] for x in self.status})==1
             and len({x["mode_sense_2a"]["execution"]["sha256"] for x in self.status})==1,
             "unexpected mode page behavior; isolate changed run")
        return dict(current_media_states=self.status,exact_legacy_page_00=dict(execution=r00,sense=s00),
                   ejected_read10=dict(execution=fail,sense=sf),
                   identical_mode_sense_01_and_2a_per_page_across_four_states=True,
                   pvd_read10_read_cd_reinsert_sha256=hx(before),
                   model_codes_interpreted_using="SFF-8020i Table 59 (legacy medium only)",
                   guest_mode_sense_command_substituted=False)

    def end(self):
        s=next(x["stats"] for x in self.mon.do("query-blockstats") if x["device"]=="ide0-cd0")
        need(s["wr_bytes"]==0 and s["rd_bytes"]>=SECTOR and sha(self.original)==BNL,
             "not read-only device/media")
        return dict(pc_at_reset=self.pc,backend_write_bytes=0,original_unchanged=True,
                    separate_transport_not_cdfs=True,read_operations=self.reads)


@contextmanager
def session(stage,original,qemu,qemu_data):
    original=check_media(original)
    qemu=plain(qemu)
    need(sha(qemu)==QEMU and qemu_data.is_dir(),"incorrect pinned QEMU profile")
    mode=importlib.import_module("qemu_atapi_matrix_008")
    lib=importlib.import_module("r2d_optical_lifecycle_mf7")
    qmp=runpy.run_path(str(stage/"genesis_002/emulation.py"))["QMP"]
    with TemporaryDirectory(prefix="omega011-optical-") as tmp, original.open("rb") as f:
        with mode.boot(qemu,qemu_data.resolve(),original,Path(tmp),lib,qmp) as (q,mon,pc):
            yield Device(q,mon,lib,mode,pc,original,f)


def run(repo, original, qemu, qemu_data):
    stage=stage_for(repo)
    with session(stage,original,qemu,qemu_data) as dev:
        iq=dev.inquire()
        contrast=dev.cycle()
        transport=dev.end()
    return dict(schema="omega011-readonly-atapi-medialifecycle-v1",base=BASE,
                original_sha256=BNL,qemu_sha256=QEMU,inquiry=iq,contrast=contrast,
                transport=transport,oem_or_guest_code_executed=False,live_cdfs=False,
                live_file_handle=False,pristine_qemu=True,iso_created=False,status=STATUS)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for a in ("repo","original","qemu","qemu-data"):
        p.add_argument("--"+a,type=Path,required=True)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))


if __name__=="__main__":
    main()
