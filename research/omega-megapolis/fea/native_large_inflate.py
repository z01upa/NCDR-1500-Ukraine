"""Exercise owner-local Siemens inflate on generated data; no renderer claim."""
import hashlib,json,struct,sys,zlib
from pathlib import Path
from tools.s4_field_291 import VM

def sha(b):return hashlib.sha256(b).hexdigest()

def main():
    nfile,cfile=map(Path,sys.argv[1:])
    nav=nfile.read_bytes();core=cfile.read_bytes()
    assert sha(nav)=="91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9"
    assert sha(core)=="9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f"
    wanted=("87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751",
            "f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3",
            "781947e5f45fc07a307c58e4a4396a7121636fbc0bb049bb02abf2e0607201f6",
            "5783369285e91b1c73b0ae0efd7e9b6aa220832ac0551f8e162458a3e10115db")
    metadata=json.loads(nfile.with_name("module.json").read_text())
    assert [r["sha256"] for r in metadata["sections"][1:]]==list(wanted)
    mappings=[]
    for sect in metadata["sections"][1:]:
        sec=nfile.with_name(f"section_{sect['index']}.bin").read_bytes()
        assert sha(sec)==sect["sha256"]
        for addr in (metadata["link_base"]+sect["rva"],sect["runtime_va"]):
            mappings.append((addr,sec))
    class Linked(VM):
        def read(self,a,n):
            for addr,blob in ((0x00fd1000,self.rom),(0x03fa1000,core),(0x01fa1000,core)):
                if addr<=a<a+n<=addr+len(blob):return blob[a-addr:a-addr+n]
            return super().read(a,n)
    logical=b"".join(hashlib.sha256(struct.pack("<I",j)).digest() for j in range(21))
    logical=(logical*74)[:49360]
    assert len(logical)==49360 and len(set(logical))>200
    good=zlib.compress(logical,9)
    bad=good[:-1]+bytes([good[-1]^1])
    assert zlib.decompress(good)==logical
    try:zlib.decompress(bad)
    except zlib.error:pass
    else:raise AssertionError("invalid independent negative")
    dest,scratch,arena=0x17000000,0x17020000,0x18000000
    cases=[]
    for mode,packed in (("valid",good),("bad_adler32",bad)):
        vm=Linked(nav);allocations=[]
        def alloc(m):
            q=m.regs()["r4"];assert 0<q<=65536
            d=arena+sum((a+15)&~15 for a in allocations)
            assert d+q<arena+0x80000
            allocations.append(q)
            m.put(d,bytes(q));m.set(m.ctx.registers["r0"],d)
        def free(m):
            assert arena<=m.regs()["r4"]<arena+0x80000
        def setup(m):
            for a,blob in mappings:m.put(a,blob)
            for a,blob in ((0x19000000,bytes(65536)),(dest-1,b'\x5a'+b'\xa5'*len(logical)+b'\x5a'),
                           (scratch,packed),(0x010d7068,struct.pack("<I",0x03fc3c24))):
                m.put(a,blob)
        vm.run(b'',entry=0x01053ed0,allowed=(0x00fd1000,0x01ffffff),
            allowed_extra=((0x02fd1000,0x030b3fff),(0x03fa1000,0x03fa1000+len(core))),
            abi={"r4":dest,"r5":len(logical),"r6":scratch,"r7":len(packed),"r15":0x19008000},
            setup=setup,call_hooks={(0x01053eb0,0x0101eef8):alloc,(0x01053ec2,0x0101ef24):free,
                (0x03053eb0,0x0101eef8):alloc,(0x03053ec2,0x0101ef24):free},budget=4000000)
        ret=vm.regs()["r0"]
        out=vm.read(dest,len(logical))
        assert vm.read(dest-1,1)==vm.read(dest+len(logical),1)==b'\x5a'
        if mode=="valid":assert ret==len(logical) and out==logical
        else:assert ret!=len(logical)
        cases.append(dict(case=mode,packed_bytes=len(packed),returned_count=ret,
            output_sha256=sha(out),exact_output=out==logical,guard_bytes_unchanged=True,
            instructions=vm.steps,allocations=allocations))
    print(json.dumps(dict(scope="ORIGINAL_ISOLATED_INFLATER_GENERATED_INPUT_HOST_ALLOC_FREE_ONLY",
        logical_bytes=len(logical),logical_sha256=sha(logical),nav_sha256=sha(nav),core_sha256=sha(core),
        device_or_CID_proven=False,stock_largest_cell_not_replayed=True,release="NO_GO",cases=cases),indent=2,sort_keys=True))

if __name__=="__main__":main()
