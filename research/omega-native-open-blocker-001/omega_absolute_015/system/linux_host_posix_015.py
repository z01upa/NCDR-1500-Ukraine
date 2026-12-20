#!/usr/bin/env python3
"""Independently compare ordinary Linux host POSIX VFS against the R2D guest."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

RECEIPT_EXPECTED = "aee78e4a4fdaf2375cff1863cc3dcf2ce24ae2c8232e16484c40e1aa6f35a5bd"
HERE = Path(__file__).resolve().parent


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sysread(fd, size):
    try:
        return os.read(fd,size), None
    except OSError as e:
        return b"", -e.errno


def read_window(fd, label, req, *, invalid=False):
    offset=0 if invalid else os.lseek(fd,0,os.SEEK_CUR)
    body, error = sysread(fd,req)
    count=error if error is not None else len(body)
    if not invalid:
        need(os.lseek(fd,0,os.SEEK_CUR)==offset+len(body), "host read advancement")
    else:
        need(error==-errno.EBADF, "host stale descriptor")
    return {"window":label,"starting_offset":offset,"signed_read_result":count,"payload_sha256":sha(body)}


def event(name, value):
    return {"event":name,"value":value}


def exercise_file(path):
    a=os.open(path,os.O_RDONLY)
    results=[read_window(a,"first64",64)]
    b=os.dup(a)
    results.append(read_window(b,"dup_shared",17))
    c=os.open(path,os.O_RDONLY)
    results.append(read_window(c,"independent64",64))
    need(os.lseek(a,0,os.SEEK_CUR)==81 and os.lseek(c,0,os.SEEK_CUR)==64,
         "wrong host duplicate vs independent offset")
    r,w=os.pipe()
    unforked=bytearray(b"\x23")
    child=os.fork()
    if child==0:
        try:
            os.close(r)
            unforked[0]^=0x4e
            os.lseek(a,4090,os.SEEK_SET)
            changed=[event("child_private_byte",unforked[0]),read_window(a,"child_boundary",24)]
            payload=json.dumps(changed,sort_keys=True).encode("ascii")
            need(os.write(w,payload)==len(payload),"short child IPC")
            os.close(w)
            os._exit(0)
        except Exception:
            os._exit(11)
    os.close(w)
    got, status=os.waitpid(child,0)
    need(got==child and os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,
         "no host child result")
    msg=os.read(r,2048)
    os.close(r)
    results+=json.loads(msg)
    need(os.lseek(a,0,os.SEEK_CUR)==4114 and os.lseek(c,0,os.SEEK_CUR)==64,
         "wrong host inherited vs independent offset")
    results.append(event("parent_observed_fork_position",os.lseek(b,0,os.SEEK_CUR)))
    results.append(event("parent_private_byte",unforked[0]))
    os.close(c)
    results.append(read_window(c,"closed_before_reopen",64,invalid=True))
    os.close(a)
    need(os.lseek(b,0,os.SEEK_CUR)==4114, "host dup was closed along with sibling")
    os.lseek(b,0,os.SEEK_SET)
    results.append(read_window(b,"full",7000))
    results.append(read_window(b,"full_eof",81))
    try:
        unexpected=os.open(path.with_suffix(".absent"),os.O_RDONLY)
    except OSError as e:
        need(e.errno==errno.ENOENT,"host missing path didn't return ENOENT")
        results.append(event("missing_file",-e.errno))
    else:
        os.close(unexpected)
        raise ValueError("missing path unexpectedly opened")
    os.close(b)
    d=os.open(path,os.O_RDONLY)
    results.append(read_window(d,"reopen64",64))
    os.lseek(d,6652,os.SEEK_SET)
    results.append(read_window(d,"short_tail",32))
    results.append(read_window(d,"tail_eof",32))
    os.close(d)
    results.append(read_window(d,"closed_after_reopen",77,invalid=True))
    results.append(event("all_observations_complete",1))
    return results


def run():
    # Generate identical authored input independently, byte-by-byte.
    raw=bytearray(6663)
    for i in range(len(raw)):
        raw[i]=(71*i ^ 29*(i//8) ^ 149*(i//256)) % 256
    receipts=(HERE/"LINUX-R2D-FILE-015.json").read_bytes()
    need(sha(receipts)==RECEIPT_EXPECTED, "wrong frozen VM receipt")
    expected=json.loads(receipts)["versions"]
    need(set(expected)=={"qemu-10.0.13","qemu-11.1.4"},"wrong QEMU comparison matrix")
    output={}
    for tag,mode in (("positive",False),("changed_byte4096",True)):
        blob=raw.copy()
        if mode: blob[4096] ^= 0x40
        with tempfile.TemporaryDirectory(prefix="o15-linux-posix-oracle-") as tmp:
            path=Path(tmp)/"private.fixture"
            path.write_bytes(blob)
            got=exercise_file(path)
            need(path.read_bytes()==blob,"ordinary oracle modified authored read-only file")
        for name, case in expected.items():
            run=case["runs"][tag]
            need(sha(blob)==run["fixture_sha256"],name+" source input differs")
            observations=run["observations"]
            need(observations[0]==event("linux_init",1),"missing actual pinned guest init evidence")
            need(got==observations[1:],f"guest {name} and host POSIX observations differ")
        output[tag]={"fixture_sha256":sha(blob),"matched_host_observations":len(got),
                     "matched_stock_qemu_versions":sorted(expected)}
    return {"schema":"omega015-host-posix-lifecycle-differential-v1","frozen_vm_receipt_sha256":RECEIPT_EXPECTED,
            "scope":"actual independent Linux host process and file operations on author fixture; not OEM",
            "release":"BLOCKER 001 / NO_GO","gates_promoted":[],"cases":output}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.parse_args()
    try:
        print(json.dumps(run(),sort_keys=True,indent=2))
    except (OSError,ValueError) as e:
        print("o15 host POSIX:",e,file=sys.stderr)
        return 2
    return 0


if __name__=="__main__":
    raise SystemExit(main())
