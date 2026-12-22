#!/usr/bin/env python3
"""Re-read the *committed* public technical and session receipts. Does not run or simulate the OEM."""
import argparse, hashlib, json, subprocess
from pathlib import Path
BASE = "98c33386086fafbd158c8c2d2dda1a0b578ab7c6"
P = "research/omega-native-open-blocker-001/"
T = {
 "genesis":"research/omega-genesis-final/README.uk.md", "owner_012":P+"omega_absolute_012/integration/PHYSICAL-012.uk.md",
 "stock_observation":P+"001C-STOCK-SESSION.uk.md", "catalogue":P+"omega_absolute_029/oem/OEM-COMPATIBILITY-029.json",
 "hw":P+"omega_absolute_025/platform/OEM-PLATFORM-CONTRACT.md", "boot":P+"omega_absolute_025/platform/OEM-EXECUTION-STATUS.json",
 "component":P+"omega_absolute_021/platform/PLATFORM-021.json", "factorial":P+"omega_absolute_025/platform/QEMU-FACTORIAL.json",
 "bench":P+"omega_absolute_026/completion/platform/REFERENCE-STAND-QUALIFICATION.uk.md", "sdk":P+"omega_absolute_025/provider/SDK-QUALIFICATION.json",
 "client":P+"omega_absolute_025/provider/CLIENT-BUILD-STATUS.json", "files":P+"omega_absolute_029/provider/W32A-STATUS-029.json",
 "offline":P+"omega_absolute_025/provider/OFFLINE-READBACK.json", "manager":P+"omega_absolute_029/provider/DATA-MANAGER-STATUS-029.json",
 "route":P+"omega_absolute_025/navigation/NATIVE-ROUTE-STATUS.json", "atlas":P+"omega_absolute_029/nav/ATLAS-STATUS-029.json",
 "stock_029":P+"omega_absolute_029/oem/OEM-EXECUTION-STATUS-029.json", "master_029":P+"omega_absolute_029/master/MASTER-ACCEPTANCE-029.json",
 }
def digest(data): return hashlib.sha256(data).hexdigest()
def jsonbytes(v): return (json.dumps(v, ensure_ascii=False, indent=2, sort_keys=True)+"\n").encode()
def read(repo,path): return subprocess.check_output(["git","-C",str(repo),"show",BASE+":"+path])
def check(ok,what):
 if not ok: raise ValueError(what)
def build(repo):
 raw={k:read(repo,p) for k,p in T.items()}
 j={k:json.loads(raw[k]) for k,v in T.items() if v.endswith(".json")}
 refs={k:{"repo_path":v,"sha256":digest(raw[k])} for k,v in T.items()}
 # Reconciliation, not another QEMU experiment.
 q=j["factorial"]; check(q["bit_order"]==["TMU","PTEA-read","TC-SA-array-read"] and len(q["runs"])==8 and q["oem_runs"]==0,"factorial scope")
 for bits,v in q["runs"].items():
  a,b,c=map(int,bits); chk=v["timer"]["late_unmask"]
  check((chk["irq"],chk["intevt"])==((1,1024) if a else (0,0)), "late unmask")
  at=v["attributes"]["False"]; n=(16 if c else 8)
  check((at["direct_ITLB_hits"],at["captured_UTLB_hits"])==(n,n), "array readback")
  if b: check(v["attributes"]["True"]["later_PTEA_read"]==list(range(15,-1,-1)), "PTEA readback")
 component=j["component"]["prefix"]["qemu-ptea-arrays"]
 check(component["last_stop_pc"]=="0x8c1f4960" and component["OEM_board_read_executed"] is False, "component stop")
 client_sources=j["files"]["sources_rechecked_not_target_builds"]
 check(len(client_sources)==7 and all(digest(read(repo,r["path"]))==r["sha256"] for r in client_sources.values()), "seven authored source snapshots")
 audit=j["offline"]["benelux"]["audit"]
 check(len(audit["entries"])==audit["count"]==23 and sum(r["size"] for r in audit["entries"])==audit["bytes"]==263696013, "aggregate offline identity")
 check(all(r["two_independent_opens_equal"] and r["first_read_bytes"]+r["remaining_bytes"]==r["size"] for r in audit["entries"]), "offline extent accounting")
 check(j["files"]["native_bytes"]==0 and j["boot"]["native_sessions"]==0 and j["stock_029"]["native_cold_boot_sessions"]==0, "unexpected baseline native reports")
 check(not any(j["master_029"][k] for k in ["Atlas","Data_Manager","RouteCalculation","W32A","physical_acceptance"]), "baseline gate mismatch")
 rows=[]
 def row(key,level,fact,limit,*keys): rows.append(dict(key=key,level=level,fact=fact,does_not_prove=limit,references=list(keys)))
 row("genesis","HISTORICAL_OFFLINE","GENESIS counted eight regional discs; nonregional service disc is not an ordinary map or valid control. Resource files were catalogued, not natively accepted.","Native registration, physical media or new access.","genesis")
 row("equipment","PHOTO_AND_CATALOGUE","Two comparison units share unit labels Siemens 313203739, 5WK76630 and GM 9226471; exchange 9192613 / 17 80 097 differs from production and core-return 95 17 146. UR6 is the head option; UV9 the colour-display option. KK/KJ remain candidate displays.","An identified specimen revision matched to a board support package or display. A photo is evidence only about the photographed sample.","catalogue","hw","boot")
 row("processor","CHIP_FAMILY_AND_EMULATOR","HG73C504FE / 6532672090 and Lattice ispLSI2032VE are sample markings; DA-34-01A / 321000-2480A700 is an optical mechanism identifier. SH7751R is a comparison platform.","A pin- or register-compatible Siemens implementation or the purpose of the programmable logic.","hw","bench")
 row("ce_boot","ISOLATED_OEM_COMPONENT","Unchanged CE component in a configured SH-4 harness reached a stop before external access. No board response was read. No two cold stock Windows CE 2.12 boots, process/thread lifecycles or services were observed.","Running the OS from reset on NCDR 1500. E8000S instrument memory is not Siemens peripheral identification.","component","boot","bench")
 row("tmu","GENERIC_PLATFORM_CONTROL","Eight historical patch combinations differentiate deferred overflow delivery: patched one IRQ (0x400), unpatched none; no TMU events in component prefix.","Siemens interrupt wiring or normal boot.","factorial","component")
 row("mmu_ptea_tc_sa","GENERIC_PLATFORM_CONTROL","PTEA guest write/read covers 16 values when enabled; ITLB/UTLB properties improve from 8 to 16 of 16 after TC/SA readback change.","Unknown board-specific reset or device decode.","factorial","hw")
 row("sdk","SOURCE_ONLY","All seven original client-source hashes matched. No qualified target toolchain receipt and no independent target PE builds. The author client is not the SDK.","Target ABI from an SH-4 marker, desktop PE, or equal imported names.","sdk","client","files")
 row("w32a","REFERENCE_ONLY","The full ROM font digest is known offline; no documented native handle/session or bytes via W32A.","Thread context, FILESYS init, or actual API byte provenance.","files","stock_029")
 row("cdfs","OFFLINE_FILE_PROVIDER","Reconciled 23 entries and 263696013 bytes in the historical host readback; two matching independent opens per entry in the archived receipt.","A fresh OEM CDFS mount, successful new device reads, or a read on this pass.","offline","manager")
 row("data_manager","UNOBSERVED","Stock media recognition and normal region registration with graphics and route consumer handoff are separately required.","Proof from copied resources or a directory listing.","manager","stock_029")
 row("owner_visible","HISTORICAL_UI_NOT_SYSTEM_PROOF","Historical Delft photos do not show a continuous new disc-dependent address search, removal and reopen. A read-error screen is not a diagnosis.","Live file operations, full stock mount, attribution to the disc/drive, or acceptance of authored media.","stock_observation","owner_012")
 row("route","ISOLATED_ORACLE_NOT_STOCK","No native SetDestination, final route result, finalized cost, maneuvers or stock recalculation receipt.","That raw scoring, offline reachability or a number on screen is a normal native route.","route","atlas")
 row("atlas","HOST_RENDER_NOT_STOCK","Independent actual-file FEA frames were recorded; zero stock frames in the formal receipt.","Original frame buffer, complete stock Atlas handoff, live refresh, or supported native scales.","atlas","stock_029")
 return {"campaign":31,"base":BASE,"gate":"BLOCKER 001 / NO_GO","evidence":rows,"sources":refs,"independently_reconciled_prior_receipts":{"qemu_configuration_receipts":8,"authored_source_digests":7,"original_offline_member_receipts":23,"offline_receipt_bytes":263696013,"new_generic_runs":0,"new_native_runs":0},"scope":"Read original public git blobs pinned to O29. No new OEM session, board experiment, firmware read/modification, SDK acquisition or release."}
if __name__=="__main__":
 ap=argparse.ArgumentParser(); ap.add_argument("repo",type=Path); ap.add_argument("--compare",type=Path); a=ap.parse_args()
 data=jsonbytes(build(a.repo))
 if a.compare:
  check(data==a.compare.read_bytes(),"evidence differs"); print("PASS: prior receipts only; native sessions = 0")
 else:
  import sys
  sys.stdout.buffer.write(data)
