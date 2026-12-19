"""Run unchanged NavigationRem address bounds and nearest leaves on original BeNeLux MP0.

Only stock range, selection, and S5-record leaves; host carries known benign input.
Does not run provider, CoLocation, route engine, or any firmware installer.
"""
from argparse import ArgumentParser
from hashlib import sha256, file_digest
import importlib.util
import json
from pathlib import Path
from struct import pack, unpack, unpack_from
import sys

BASE = "547ae45cc486e1aa4175e2dacd371287b5d22064"
TREE = Path("research/omega-native-open-blocker-001")
SOURCE = {
    "h23_process/native_address.py": "b56af6203885fe282171f9c0044379b384b4214bf77d1e1d5a5a597c5792171f",
    "genesis_001/regional_metadata.py": "bffd77213d97052f93916b3068ed1617daa407cd672fa3f15fa2fd570d13a954",
    "one_road/s4_field_291.py": "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8",
}
NAV = "91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9"
TEXT_BASE = 0xfd1000
MIN_SENTINEL, MAX_SENTINEL = 0, 999999
COLLECT = {8:(0xfffd20,0xfffe46),9:(0xffff80,0x10000a6)}
GUARD = b"q" * 16


def need(ok, what):
    if not ok:
        raise ValueError(what)


def frozen(root, name):
    p = root/TREE/name
    need(sha256(p.read_bytes()).hexdigest() == SOURCE[name], "wrong helper baseline revision")
    spec = importlib.util.spec_from_file_location(p.stem, p)
    m = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = m
    spec.loader.exec_module(m)
    return m


def media_resource(iso, iso_reader, expected_mp0):
    with iso.open("rb") as f:
        iso_pin = file_digest(f, "sha256").hexdigest()
        need(iso_pin == iso_reader.ISOS["7184"], "exact original BeNeLux ISO required")
        pvd = iso_reader.read(f, 32768, 2048)
        need(pvd[:7] == b"\x01CD001\x01", "primary descriptor")
        root = iso_reader.directory(f, iso_reader.ir(pvd[156:190]))
        db = iso_reader.directory(f, root["DB"])
        pos, size = db["BNLZ.MP0"]
        need(94 <= size <= 128 << 20, "original MP0 physical bounds")
        mp = iso_reader.read(f, pos, size)
    need(sha256(mp).hexdigest() == expected_mp0, "wrong original MP0 body")
    return iso_pin, mp


class Runner:
    def __init__(self, repo, modules):
        self.h = frozen(repo, "h23_process/native_address.py")
        self.m = frozen(repo, "one_road/s4_field_291.py")
        self.text = self.h.pin(modules/"NavigationRem.dll/section_0.bin", NAV)
        need(unpack_from("<I", self.text, 0x101ebac-TEXT_BASE)[0] == MAX_SENTINEL and
             unpack_from("<I", self.text, 0xffeb28-TEXT_BASE)[0] == MAX_SENTINEL,
             "native producer and consumer high sentinel mismatch")

    def new(self):
        # Exact text bytes, no runtime provider or kernel hooks.
        v = self.m.VM(self.text)
        v.base = TEXT_BASE
        return v

    def candidate(self, p, section, row):
        n, o, s = self.m.NODE, self.m.OUT, self.m.STACK
        nd, normal_steps = self.h.normalize(self.new,n,o,section,row,1)
        decoded = self.h.decode(self.new,n,o,section,nd,row)
        edge, _, owner = self.h.split(row)
        key = (p<<12) | edge
        def setup(v):
            v.put(s+0x10,pack("<III",o,0,1))
            v.put(o+52,GUARD)
        vm = self.new()
        lo,hi = COLLECT[section]
        data,_ = vm.run(nd,entry=lo,allowed=(lo,hi),allowed_extra=(self.h.LEAF,self.h.LOOKUP),
                        setup=setup,output_size=52+len(GUARD),budget=999,
                        abi={"r4":n,"r5":1,"r6":p<<12,"r7":owner})
        need(vm.regs()["r0"] == 1 and data[-16:] == GUARD and unpack_from("<II",data)==(key,owner),
             "incorrect stock local candidate")
        need(self.h.ranges(data[8:28]) == (tuple(decoded["selectors"]), tuple(decoded["ranges"])),
             "stock selector or range differs between decoder and collector")
        return data[:52],decoded,{"normalizer":normal_steps,"decoder":decoded["steps"],"collector":vm.steps}

    def probe(self, d, q, expect_exact):
        n, o, s = self.m.NODE, self.m.OUT, self.m.STACK
        def setup(v):
            v.put(o,pack("<IIII",0,MAX_SENTINEL,MIN_SENTINEL,0xfec0ffee))
            v.put(s+0x14,pack("<II",n,len(d)//52))
            v.put(s+0x50,pack("<I",o+12))
        vm = self.new()
        # Miss path ends at numerical outputs. Never enter the subsequent edge-key/output tail for a miss.
        stop = 0x101eb94 if expect_exact else 0x101eb82
        data,_ = vm.run(d,entry=0x101ea56,stop_at=stop,allowed=(0x101ea56,stop-2),
                        abi={"r8":q,"r11":o+8,"r12":o+4,"r13":o},
                        setup=setup,output_size=16,budget=1200)
        exact,hi,lo,key = unpack("<IIII",data)
        need(exact == int(expect_exact), "numeric exact predicate disagrees with reviewed case")
        return (lo,hi,key), vm.steps

    def fallback(self, q, lo, hi):
        n, o, s = self.m.NODE, self.m.OUT, self.m.STACK
        def setup(vm):
            vm.put(n,pack("<II",lo,hi))
            vm.put(s+0x20,pack("<I",0))  # observed miss flag from preceding genuine chooser
        v = self.new()
        result,_ = v.run(b"",entry=0xffea60,stop_at=0xffeaa4,allowed=(0xffea60,0xffeaa2),
                         abi={"r12":q,"r14":n,"r9":o},setup=setup,budget=64,output_size=4)
        return unpack("<I",result)[0], v.steps

    def s5(self, page, ordinal):
        n,o = self.m.NODE,self.m.OUT
        base,count,stop = unpack_from("<HHH", page, 20)
        need(0 <= ordinal < count and 46 <= base < stop <= len(page) and stop == base + 14*count,
             "original S5 locator bounds")
        wire = page[base+14*ordinal:base+14*(ordinal+1)]
        vm = self.new()
        output,_ = vm.run(wire,entry=0x104d8a0,allowed=(0x104d8a0,0x104d97a),
                          abi={"r4":o,"r5":1,"r6":n},budget=400,output_size=16)
        length=unpack_from("<I",wire,10)[0]
        need(length > 0 and length == unpack_from("<I",output,12)[0], "S5 length readback differs")
        return {"S5_wire_sha256":sha256(wire).hexdigest(),"native_S5_length_matches_LE32":True,
                "S5_normalizer_steps":vm.steps}


def experiment(repo, modules, iso, per_format=8):
    need(1<=per_format<=16,"control budget range")
    r = Runner(repo, modules)
    iso_pin,mp=media_resource(iso,frozen(repo,"genesis_001/regional_metadata.py"),r.h.MP0_SHA)
    controls = {8:[],9:[]}
    directions = {8:set(),9:set()}
    for p in range(min(unpack_from("<I", mp, 86)[0],1536)):
        page = r.h.parcel(mp,p)
        for sec, width in [(8,11),(9,13)]:
            if len(controls[sec]) >= per_format:
                continue
            table,_ = r.h.table(page,sec)
            for rownum,at in enumerate(range(0,len(table),width)):
                row = table[at:at+width]
                modes, ends, _, delta = r.h.expected_range(row,sec)
                if modes.count(3)!=1 or 2 in modes or not delta or delta%2 != 0:
                    continue
                mode = next(x for x in modes if x != 3)
                a,b=ends[modes.index(mode)]
                lo,hi=sorted((a,b))
                if lo < 4 or hi >= 999990 or hi-lo < 4:
                    continue
                direction = "increasing" if delta > 0 else "decreasing"
                if len(controls[sec]) == per_format-1 and per_format>1 and len(directions[sec])==1 and direction in directions[sec]:
                    continue
                d, read, steps = r.candidate(p,sec,row)
                found=[]
                edge,_,_=r.h.split(row)
                for kind, q in (
                    ("only_upper", lo-2),
                    ("only_lower", hi+2),
                    ("wrong_parity", lo+1),
                ):
                    (lower,upper,_),probe_steps = r.probe(d,q,False)
                    # Lower/upper bounds enclose the range in normalized order.
                    # For query strictly below all rows, native high neighbor must
                    # be the low endpoint; vice versa at the upper edge.
                    want = {
                        "only_upper": (MIN_SENTINEL,lo),
                        "only_lower": (hi,MAX_SENTINEL),
                        "wrong_parity": (MIN_SENTINEL,MAX_SENTINEL),
                    }[kind]
                    need((lower,upper)==want, "native one-sided/conditional bound differs from oracle")
                    chosen, f_steps = r.fallback(q,lower,upper)
                    entry = {"kind":kind,"chooser_steps":probe_steps,"fallback_steps":f_steps,
                             "lower_present":lower != MIN_SENTINEL, "upper_present":upper != MAX_SENTINEL}
                    if kind != "wrong_parity":
                        need(chosen==(lo if kind=="only_upper" else hi),"one-sided fallback must choose present bound")
                        (_,_,key),f2=r.probe(d,chosen,True)
                        need(key == (p<<12)|edge,"follow-up exact chooser changed physical edge")
                        entry["follow_up_exact_S5"] = True
                        entry["follow_up_steps"] = f2
                    else:
                        need(chosen == 0,"both absent: finish this local leaf at zero, not a house claim")
                        entry["fallback_leaf_returned_zero"] = True
                    found.append(entry)
                controls[sec].append({"parcel":p,"wire_row_ordinal":rownum,"physical_S5":edge,
                                      "direction":direction,"row_sha256":read["row_sha256"],
                                      "native_stage_steps":steps,"contained_variant":f"S{sec}", "cases":found}
                                     |r.s5(page,edge))
                directions[sec].add(direction)
                break
        if all(len(x)==per_format for x in controls.values()):
            break
    need(all(len(x)==per_format for x in controls.values()), "could not find the requested genuine independent cases")
    return {"schema":"mf008-native-address-one-sided-v1","base":BASE,
            "stock_NavigationRem_text_sha256":NAV,"input_BeNeLux_ISO_sha256":iso_pin,"input_MP0_sha256":r.h.MP0_SHA,
            "helper_sha256":SOURCE,"case_count":sum(len(c["cases"]) for s in controls.values() for c in s),
            "native_local_controls":controls,"normalization_and_leaf_only":True,"live_provider":False,
            "full_address_lookup":False,"db_colocation":False,"set_destination":False,
            "native_route":False,"release":"BLOCKER 001 / NO_GO"}


def main():
    p=ArgumentParser(description=__doc__)
    for f in ("repo","modules","iso"):
        p.add_argument(f,type=Path)
    p.add_argument("--per-format",type=int,default=8)
    print(json.dumps(experiment(**vars(p.parse_args())),sort_keys=True,indent=2))


if __name__=="__main__":
    main()
