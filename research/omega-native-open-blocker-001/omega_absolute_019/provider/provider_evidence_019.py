"""Audit application observations from a normal SDK client, not live OEM proof."""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys

HEAD = struct.Struct("<12I")
STREAM = struct.Struct("<9I32s32s")
DETAIL = struct.Struct("<8I")
READ = struct.Struct("<4I")
ROW = STREAM.size + DETAIL.size + 3 * READ.size
FRAME = HEAD.size + 25 * ROW
P18_SOURCE = (
    "research/omega-native-open-blocker-001/omega_absolute_017/provider/"
    "PROVIDER-SOURCE-PLAN-017.json"
)
BASE17 = "712d4f60d86d3ce3b36453929fe5386ffc755605"
BASE18 = "d5d0c757b608987c272a46f439a170fe76117e85"
ROOT18 = Path(P18_SOURCE).parents[2] / "omega_absolute_018/provider"
BINARY_INSPECTOR_SHA = "ba841b54ad4c33f18b5c6f56acf25bd641df84ee5d5be08e0f5fee07cf882576"
ORACLE_SHA = "547528c95e64c20dfa476c67885ebeb052ff5c127974854b9d1712dbf58a18e3"
LIMIT = "BLOCKER 001 / NO_GO"


def need(cond, txt):
    if not cond:
        raise ValueError(txt)


def digest(b):
    return sha256(b).hexdigest()


def read_fixed(p, n):
    need(p.is_file() and not p.is_symlink(), "regular local input required")
    with p.open("rb") as f:
        b = f.read(n+1)
    need(len(b) <= n, "input exceeded upper bound")
    return b


def source_ref(repo):
    head = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(repo), "rev-parse", "HEAD"],
        text=True, timeout=15,
    ).strip()
    need(head == BASE17, "exact OMEGA 017 source-reference checkout required")
    raw = read_fixed(repo / P18_SOURCE, 131072)
    need(digest(raw) == ORACLE_SHA, "wrong pinned file-source inventory")
    return json.loads(raw)


def nonce(value):
    need(type(value) is str and len(value) == 16 and
         all(x in "0123456789abcdefABCDEF" for x in value) and int(value, 16) != 0,
         "need independently assigned nonzero 16-digit hexadecimal capture nonce")
    return int(value, 16)


def unpack_row(raw, index, expected, rom):
    at = HEAD.size + ROW * index
    g,h,n,consumed,reads,first,eof,status,error,prefix,complete = STREAM.unpack_from(raw, at)
    attrs, hi, tried, passed, ae, oe, se, ce = DETAIL.unpack_from(raw, at + STREAM.size)
    events = [READ.unpack_from(raw, at + STREAM.size + DETAIL.size + i*READ.size) for i in range(3)]
    need(g == index + 1 and 1 <= status <= 9 and tried in (1,3,23,31)
         and not passed & ~tried and eof in (0,1) and consumed <= expected["bytes"]
         and reads <= 24001, "inconsistent lifecycle state")
    need(bool(tried & 16) == bool(passed & 2) == (0 < h < 0xffffffff),
         "ordinary close attempt is missing for a real opened object")
    need(not passed & 4 or passed & 2, "size before open")
    need((bool(tried & 8) == bool(reads)) and
         (not tried & 8 or (bool(passed & 4) and hi == 0)),
         "read before exact bounded size")
    need(all(x == (0,0,0,0) for x in events[min(reads,3):]),
         "undeclared request records")
    for q, got, ok, re in events[:min(reads,3)]:
        need(1 <= q <= 8192 and ok in (0,1) and (status == 6 or got <= q)
             and (not ok or re == 0), "invalid ordinary read observation")
    need(bool(passed & 1) == (not bool(ae))
         and (not passed & 2 or oe == 0) and (not passed & 4 or se == 0)
         and (not passed & 16 or ce == 0),
         "successful API step has a contradictory error")
    if status != 1:
        need(not passed == 31, "not a failing application lifecycle")
        return {"generation":g,"complete":False,"status":status,"read_attempts":reads,
                "close_attempted":bool(tried&16),"close_observed_success":bool(passed&16)}
    need(tried == passed == 31 and not any((hi,ae,oe,se,ce,error,attrs & 0x10))
         and n == consumed == expected["bytes"] and eof == 1
         and digest_present(prefix) and complete.hex() == expected["sha256"],
         "application reported success with wrong data, extent or lifecycle")
    if rom:
        need(attrs & 0x40 and not attrs & 0x2000 and reads == 3 and first == 64 and
             events == [(64,64,1,0),(6599,6599,1,0),(1,0,1,0)] and
             prefix.hex() == expected["probe_windows"][0]["sha256"],
             "ROM must expose 64, 6599, and EOF on one open generation")
    else:
        need(consumed > 0 and 2 <= reads <= min(consumed+1,24000)
             and reads >= (consumed+8191)//8192+1 and first == events[0][1] > 0,
             "inconsistent successful optical read count")
        advancing=0
        for i,(q,got,ok,re) in enumerate(events[:min(reads,3)]):
            need(ok and not re, "failed entry in successful optical report")
            if i == reads-1:
                need(q == 1 and got == 0 and advancing == consumed, "invalid captured EOF")
            else:
                need(q == min(consumed-advancing,8192) and 0 < got <= q,
                     "invalid recorded stream prefix")
                advancing += got
        if reads > 3:
            need(advancing <= consumed and (advancing != consumed or reads == 4),
                 "prefix exhaustion contradicts remaining calls")
    return {"generation":g,"complete":True,"bytes":consumed,"sha256":complete.hex(),
            "read_attempts":reads,"close_observed_success":True}


def digest_present(b):
    return any(b)


def reconcile(raw, base, expected_nonce, optical, expected_binary_sha256):
    need(len(raw) == FRAME, "unexpected application capture length")
    need(type(expected_binary_sha256) is str and len(expected_binary_sha256) == 64
         and all(x in "0123456789abcdef" for x in expected_binary_sha256),
         "need separately recorded exact candidate-file SHA-256; no execution inferred")
    magic, n, hi, lo, scope, count, called, missing_err, unexpected, c_err, done, good = HEAD.unpack_from(raw)
    expected = [("ROM#1",base["rom"]),("ROM#2",base["rom"])]
    if optical:
        expected += sorted(base["media"]["physical_db_members"].items())
        need(len(expected)==25, "exact bounded optical member scope required")
    need(magic == 0x39314650 and n == FRAME and ((hi<<32) | lo) == nonce(expected_nonce)
         and scope == int(optical) and done == 1 and good in (0,1) and
         called in (0,1) and 1 <= count <= len(expected), "wrong completed input frame, scope or nonce")
    need(not any(raw[HEAD.size+ROW*count:]), "undeclared file records")
    rows = {label:unpack_row(raw,i,spec,i<2) for i,(label,spec) in enumerate(expected[:count])}
    observed = list(rows.values())
    need(all(x["complete"] for x in observed[:-1]), "an open after an earlier failure is unsupported")
    past_rom = count > 1 and observed[0]["complete"] and observed[1]["complete"]
    need(bool(called) == past_rom and (called or not any((missing_err, unexpected, c_err))) and
         (not unexpected or 0 < unexpected < 0xffffffff) and (unexpected or c_err==0),
         "missing-file check contradicts ROM lifecycle or absent-handle semantics")
    absent = bool(called and missing_err in (2,3) and unexpected == c_err == 0)
    if count > 2:
        need(absent, "optical open followed an unconfirmed absence control")
    all_rows = count == len(expected) and all(x["complete"] for x in observed)
    need(bool(good) == bool(absent and all_rows), "completion flag mismatch")
    if not good:
        need(not observed[-1]["complete"] or (count == 2 and not absent),
             "unjustified partial stop")
    return {"schema":"omega019.untrusted-application-capture.v1",
            "scope":"application self-report or harness only, never verified OEM execution",
            "candidate_sha256_supplied_externally":expected_binary_sha256,
            "capture_sha256":digest(raw),"nonce_matched":True,"optical_requested":bool(optical),
            "app_report_matches_pinned_reference":bool(good),"not_found_observed":absent,
            "files":rows,"genuine_session_verified":False,"w32a_verified":False,
            "cdfs_verified":False,"data_manager_verified":False,
            "new_gates_promoted":[],"release":LIMIT}


def checked_candidate(repo18, repo17, candidate):
    head = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(repo18), "rev-parse", "HEAD"],
        text=True, timeout=15,
    ).strip()
    need(head == BASE18, "exact OMEGA 018 checker checkout required")
    check = repo18 / ROOT18 / "provider_binary_018.py"
    need(digest(read_fixed(check, 65536)) == BINARY_INSPECTOR_SHA,
         "immutable binary inspector doesn't match")
    before = digest(read_fixed(candidate, 8*1024*1024))
    exports = repo17 / Path(P18_SOURCE).with_name("PROVIDER-ORDINARY-APIS-017.json")
    result = subprocess.run([sys.executable,"-B",str(check),str(candidate),"--exports",str(exports)],
                            text=True, capture_output=True, timeout=15)
    need(result.returncode == 0, "candidate lacks the pinned static PE/COREDLL import contract")
    details = json.loads(result.stdout)
    need(details["passes_static_probe_contract"] is True and
         details["candidate_sha256"] == before == digest(read_fixed(candidate,8*1024*1024)),
         "candidate, static audit and file retention do not agree")
    return before


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo17", required=True,type=Path)
    p.add_argument("--repo18", required=True,type=Path)
    p.add_argument("--application-frame", required=True,type=Path)
    p.add_argument("--candidate", required=True,type=Path,
                   help="independently retained local candidate; read only, not executed")
    p.add_argument("--nonce", required=True)
    p.add_argument("--optical", action="store_true")
    a = p.parse_args()
    try:
        reference=source_ref(a.repo17)
        candidate_sha=checked_candidate(a.repo18,a.repo17,a.candidate)
        print(json.dumps(reconcile(read_fixed(a.application_frame,FRAME),reference,
                                   a.nonce,a.optical,candidate_sha),sort_keys=True,indent=2))
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as e:
        p.exit(2,"Observation held: "+str(e)+"\n")


if __name__ == "__main__":
    main()
