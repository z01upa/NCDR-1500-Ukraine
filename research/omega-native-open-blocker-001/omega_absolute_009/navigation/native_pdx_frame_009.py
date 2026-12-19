"""Detached round trip of BeNeLux PDX with unmodified NavigationRem framing.

No synchronization, queueing, diagnostic, transport or downstream dispatch.
The socket/handle context and all OS-owned runtime state stay absent.
"""
from argparse import ArgumentParser
from functools import reduce
from hashlib import sha256
from operator import xor
from pathlib import Path
import json
import struct
import subprocess
import sys

BASE = "bb77e78e59eed93179345b1d4cd2a11f5c69a387"
TREE = Path("research/omega-native-open-blocker-001")
PREV = TREE / "omega_absolute_008/address-resources"
ENCODE = 0xfd1000
BEFORE_SEND_OR_DIAG = 0xfd12f6
PARSE = 0xfd1364
BEFORE_PARSE_DIAG = 0xfd1408
SEQ = 0x10d7588
TYPES = {0xa2: 0, 0xaf: 8, 0x88: 0}
PINS = ("pdx_trailer_geometry_008.py", "pdx_command_ingress_008.py")


def need(ok, why):
    if not ok:
        raise ValueError(why)


def hx(b):
    return sha256(b).hexdigest()


def expected_frame(command, sequence, body):
    need(type(sequence) is int and 0 <= sequence <= 7 and TYPES.get(command) == len(body),
         "outside the observed framing profile")
    value = bytes((2, sequence << 1, command, len(body))) + body + b'\x03'
    return value + bytes((reduce(xor, value),))


def select_controls(repo, original, owned_reader, helpers, fields):
    pdx, _, pin = owned_reader.original_inputs(repo, "7184", original)
    found = {}
    for c in helpers.original_categories(pdx):
        for _, bucket in c.secondary:
            for row in bucket:
                *_, q, s = fields(row.wire)
                if (1 <= q <= 7 and 1 <= s <= 3):
                    found.setdefault((q,s), row)
                if len(found) == 21:
                    break
            if len(found) == 21:
                break
        if len(found) == 21:
            break
    need(set(found) == {(q,s) for q in range(1,8) for s in range(1,4)}, "wrong original control census")
    return found, pin


def caller_band(nav):
    """Check static ordering using encodings in the real caller, not labels."""
    expected = {
        0xfd18be: bytes.fromhex("0b40251f"),  # true lock already traced in 008
        0xfd18c2: bytes.fromhex("51e400e500e69abb0044"),
        0xfd18cc: bytes.fromhex("7fe410e6fc3608e594bb3074"),
        0xfd18d8: bytes.fromhex("44e400e500e68fbb0044"),
        0xfd18e4: bytes.fromhex("0b408364"),
    }
    need(all(nav.read(va-nav.linkbase,len(raw)) == raw for va,raw in expected.items()),
         "stock caller instruction band changed")
    def half(pc): return int.from_bytes(nav.read(pc-nav.linkbase,2),"little")
    sites = (0xfd18c8,0xfd18d4,0xfd18de)
    for pc in sites:
        inst = half(pc)
        disp = inst & 4095
        if disp & 2048:
            disp -= 4096
        need(inst >> 12 == 11 and pc + 4 + 2*disp == ENCODE, "wrong stock framer target")
    return {"stock_call_sites":[hex(a) for a in sites], "stock_call_order":["0xa2","0xaf","0x88"],
            "stock_synchronization_precedes_them":True, "call_sites_static_only":True}


class TransportComponent:
    def __init__(self, old, nav):
        self.m = old.m
        self.nav = nav
        self.initial_bytes = nav.read(SEQ-nav.linkbase,4)
        need(self.initial_bytes == bytes(4), "unexpected initial counter in stock module")
        section = nav.sec(SEQ-nav.linkbase,4,stored=False)
        need(section.index == 2, "unexpected backing section of counter")
        class Local(old.m.VM):
            def read(q,a,n):
                # Only the genuine writable counter is shadowed. All its bytes
                # come from the PE data section or a preceding actual STORE.
                if a == SEQ and n == 4:
                    return super().read(a,n)
                if any(nav.linkbase+s.rva <= a <= nav.linkbase+s.rva+s.size-n
                       for s in nav.sections):
                    return nav.read(a-nav.linkbase,n)
                return super().read(a,n)
        self.vm = Local(b'')
        self.counter = self.initial_bytes
        self.wraps = 0

    def frame(self, command, body):
        q, m = self.vm, self.m
        body_ptr = m.ARGS + 0x9000
        expected = expected_frame(command, int.from_bytes(self.counter,'little'), body)
        reads = []
        def setup(v):
            v.put(SEQ, self.counter)
            v.put(body_ptr, body)
        q.run(b'',entry=ENCODE,stop_at=BEFORE_SEND_OR_DIAG,
              abi={'r4':command,'r5':len(body),'r6':body_ptr},setup=setup,
              allowed=(ENCODE,0xfd1096),
              allowed_extra=((0xfd141c,0xfd1450),(0xfd1274,0xfd12f4)),
              budget=360,output_size=0,
              watch=((body_ptr,body_ptr+len(body),"authentic previous stock bytes"),),
              observer=reads.append)
        actual = q.read(q.regs()['r15']+20,len(expected))
        need(actual == expected, "stock frame differs from independent ordinary framing oracle")
        need(all(row["kind"] == "READ" for row in reads) and
             [row["addr"] for row in reads] == list(range(body_ptr,body_ptr+len(body))),
             "stock framer did not read exactly observed command body")
        ctr = q.read(SEQ,4)
        prior = int.from_bytes(self.counter,'little')
        need(int.from_bytes(ctr,'little') == (prior + 1) % 8,"stock sequence counter moved unexpectedly")
        self.wraps += int(prior == 7)
        self.counter = ctr
        return actual, q.steps

    def parse(self, record, command, body, corrupt=False):
        q,m=self.vm,self.m
        rec, packet = m.ARGS+0x9000, m.ARGS+0xa000
        before = b'\x5b'*0x10a
        def setup(v):
            v.put(rec+8,struct.pack('<I',packet))
            v.put(packet,record)
            v.put(m.OUT,before)
        got,_ = q.run(b'',entry=PARSE,stop_at=BEFORE_PARSE_DIAG,setup=setup,
                      abi={'r4':rec,'r5':m.OUT},allowed=(PARSE,0xfd1406),
                      budget=400,output_size=len(before))
        want = bytearray(before)
        want[:len(body)+3] = record[1:4+len(body)]
        want[0x103:0x107] = bytes((0,3,record[-1],0))
        need(got == want,"decoded component storage differs from local receipt oracle")
        need(got[1] == command and q.regs()['r8'] == (0xffffffff if corrupt else 0),
             "stock receive checksum branch differs")
        need(q.read(packet,len(record)) == record and q.read(rec+8,4) == struct.pack('<I',packet),
             "stock receive unexpectedly rewrote its source")
        return q.steps


def run(repo,frozen007,decoded,modules,original):
    need(subprocess.check_output(['git','-C',str(repo),'rev-parse','HEAD'],text=True).strip()==BASE,
         "expected exact OMEGA 008 baseline")
    for name in PINS:
        p=PREV/name
        need(subprocess.check_output(['git','-C',str(repo),'show',f'{BASE}:{p.as_posix()}'])==(repo/p).read_bytes(),
             "prior native helper changed: "+name)
    sys.path.insert(0,str(repo/PREV))
    import pdx_command_ingress_008 as pinned_entry
    old=pinned_entry.upstream(frozen007)
    prior = pinned_entry.Probe(frozen007,decoded,modules)
    from pdx_native_metrics_mf7 import inventory
    mods,pins = inventory(frozen007,decoded,modules)
    nav=mods['navigationrem.dll']
    local=TransportComponent(prior.old.n,nav)
    controls,pin=select_controls(frozen007,original,
        old.frozen(frozen007,old.OLD/'pdx_primary_mf5.py'),old.frozen(frozen007,old.PREV/'pdx_secondary_mf6.py'),pinned_entry.fields)
    cases={}
    for q,s in sorted(controls):
        sample=controls[q,s]
        previous=prior.execute(sample)
        v=prior.old.n.vm
        body=v.read(v.regs()['r15']+16,8)
        need(hx(body)==previous['command_body_sha256'],"lost provenance before local framing")
        # Independent detached, actual consecutive framer calls. The native
        # caller's lock/diagnostics/transport aren't declared as completed.
        seq=[]
        for command,payload in ((0xa2,b''),(0xaf,body),(0x88,b'')):
            framed,steps=local.frame(command,payload)
            read_steps=local.parse(framed,command,payload)
            seq.append({"command":hex(command),"length":len(framed),"sha256":hx(framed),
                        "sequence_index":framed[1]>>1,"framing_steps":steps,"receive_steps":read_steps})
            if command == 0xaf:
                # Single-bit corruption in the ordinary error-detection byte:
                # preserve complete body, never reconstruct a substitute checksum.
                negative=framed[:-1]+bytes((framed[-1]^1,))
                neg_steps=local.parse(negative,command,payload,corrupt=True)
        cases[f'{q}.{s}']={"stock_pre_lock_body_sha256":hx(body),"frames":seq,
                           "single_bit_error_receiver_r8":-1,"negative_receive_steps":neg_steps}
    return {"schema":"omega-009-native-pdx-framing-roundtrip-v1","base_commit":BASE,
        "original_source":pin,"runtime_ROM":pins,
        "stock_text_sha256":hx(nav.sections[0].data),"native_starting_counter_from_image":0,
        "ending_counter":int.from_bytes(local.counter,'little'),"counter_wraps":local.wraps,
        "caller_layout":caller_band(nav),"native_controls":cases,
        "positive_stock_frames":63,"negative_stock_frames":21,
        "frame_receiver_stop":hex(BEFORE_PARSE_DIAG),"frame_sender_stop":hex(BEFORE_SEND_OR_DIAG),
        "system_synchronization_completed":False,"transport_or_command_dispatched":False,
        "generic_component_parser_is_not_the_observed_destination_peer":True,
        "provider_or_route_executed":False,"release":"BLOCKER 001 / NO_GO"}


if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    for k in ('repo','frozen007','decoded','modules','original'):
        p.add_argument('--'+k,type=Path,required=True)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))
