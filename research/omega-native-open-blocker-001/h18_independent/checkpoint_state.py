"""Detached checkpoint prototype for byte-addressed laboratory state.
Not a CE boot, hardware model, or replacement tools.ncdr228_checkpoint.
Use only at explicitly observed instruction boundaries of a pure CPU slice.
"""
import json, hashlib, copy
def digest(b):
    return hashlib.sha256(b).hexdigest()
def canonical(o):
    return json.dumps(o,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def capture(vm, next_pc, context):
    # Caller must bind immutable mappings, interpreter revision, input and run options in context.
    if not 0<=next_pc<=0xffffffff or not isinstance(context,str) or not context:
        raise ValueError("boundary/context")
    state={"schema":1,"context":context,"rom":digest(vm.rom),"base":vm.base,
           "next_pc":next_pc,"steps":vm.steps,"events":copy.deepcopy(vm.events)}
    for name in ("mem","reg","unique"):
        state[name]=sorted(getattr(vm,name).items())
    return canonical({"state":state,"sha256":digest(canonical(state))})
def restore(vm, raw, context):
    envelope=json.loads(raw)
    s=envelope["state"]
    if envelope["sha256"]!=digest(canonical(s)): raise ValueError("checksum")
    if (s["schema"],s["context"],s["rom"],s["base"])!=(1,context,digest(vm.rom),vm.base):
        raise ValueError("context mismatch")
    if type(s["next_pc"]) is not int or not 0<=s["next_pc"]<=0xffffffff or type(s["steps"]) is not int or s["steps"]<0:
        raise ValueError("invalid boundary")
    states={}
    for name in ("mem","reg","unique"):
        rows=s[name]
        if any(type(a) is not int or type(b) is not int or not 0<=a<=0xffffffff or not 0<=b<=255 for a,b in rows):
            raise ValueError("invalid byte map")
        states[name]=dict(rows)
        if len(states[name])!=len(rows): raise ValueError("duplicate address")
    if not isinstance(s["events"],list): raise ValueError("event list")
    # Validate before mutation; translations and per-instruction scratch logs are derived.
    for name,value in states.items(): setattr(vm,name,value)
    vm.events=copy.deepcopy(s["events"])
    vm.steps=s["steps"]
    vm.pc=s["next_pc"]
    vm.cache.clear()
    vm.reads=[];vm.writes=[]
    return vm.pc

def selftest():
    from types import SimpleNamespace
    def fresh():
        return SimpleNamespace(rom=b"own-toy",base=0,mem={},reg={},unique={},
            events=[],steps=0,pc=0,cache={},reads=[],writes=[])
    def instruction(v,pc):
        if pc==0: v.reg[0]=7;v.mem[8]=4
        elif pc==1: v.reg[0]+=v.mem[8];v.unique[1]=2
        elif pc==2: v.mem[9]=v.reg[0]+v.unique[1]
        else: raise ValueError("toy pc")
        v.events.append(pc);v.steps+=1;v.pc=pc+1
    a=fresh()
    for pc in range(3): instruction(a,pc)
    b=fresh();instruction(b,0)
    raw=capture(b,1,"toy-v1")
    assert raw==capture(b,1,"toy-v1")
    c=fresh();c.cache[0]="stale"
    assert restore(c,raw,"toy-v1")==1 and not c.cache
    for pc in range(1,3): instruction(c,pc)
    assert capture(a,3,"toy-v1")==capture(c,3,"toy-v1")
    def reject(fn):
        try: fn()
        except ValueError: return True
        return False
    assert reject(lambda: restore(fresh(),raw,"different"))
    d=fresh();d.rom=b"different"
    assert reject(lambda: restore(d,raw,"toy-v1"))
    altered=json.loads(raw);altered["state"]["steps"]=99
    assert reject(lambda: restore(fresh(),canonical(altered),"toy-v1"))
    return {"deterministic_capture":True,"restore_and_clear_cache":True,"continuous_equals_split":True,
            "context_rejected":True,"rom_mismatch_rejected":True,"corruption_rejected":True,
            "scope":"synthetic own toy instructions; not pypcode or CE"}
if __name__=="__main__": print(json.dumps(selftest(),indent=2))
