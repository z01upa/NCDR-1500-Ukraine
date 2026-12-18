"""Local SH4 VM checkpoint at a whole translated instruction boundary.

Keep captures private: mapped RAM can contain OEM data, including ROM aliases.
The caller must recreate the same VM subclass and external call services.
A state checksum detects corruption, not authenticity.
"""
import hashlib
import json


def sha(data):
    return hashlib.sha256(data).hexdigest()


def seal(payload):
    return sha(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())


def runs(mapping):
    out = []
    for address, byte in sorted(mapping.items()):
        if out and address == out[-1][0] + len(out[-1][1]):
            out[-1][1].append(byte)
        else:
            out.append((address, bytearray([byte])))
    return [[start, data.hex()] for start, data in out]


def expand(items):
    out = {}
    end = -1
    for start, raw in items:
        data = bytes.fromhex(raw)
        if not data or not end <= start < 2**32 or start+len(data) > 2**32:
            raise ValueError("invalid checkpoint region")
        end = start+len(data)
        out.update((start+i, byte) for i, byte in enumerate(data))
    return out


def identity(vm, row, output_size, stop_at):
    return dict(machine=f"{type(vm).__module__}.{type(vm).__qualname__}",
                rom_sha256=sha(vm.rom), rom_base=vm.base,
                input_sha256=sha(row), output_size=output_size, stop_at=stop_at)


def capture(vm, pc, row, output_size, stop_at):
    p = dict(version=1, identity=identity(vm,row,output_size,stop_at),
             pc=pc, steps=vm.steps, ram=runs(vm.mem), regs=runs(vm.reg),
             temporaries=runs(vm.unique), events=json.loads(json.dumps(vm.events)))
    return {"payload":p,"sha256":seal(p)}


def restore(vm, checkpoint, row, output_size, stop_at):
    p = checkpoint["payload"]
    if checkpoint["sha256"] != seal(p):
        raise ValueError("checkpoint checksum")
    if p["version"] != 1 or p["identity"] != identity(vm,row,output_size,stop_at):
        raise ValueError("checkpoint input or VM identity mismatch")
    if not 0 <= p["pc"] < 2**32 or p["pc"] % 2 or p["steps"] < 0:
        raise ValueError("invalid checkpoint boundary")
    mem, reg, unique = (expand(p[k]) for k in ("ram","regs","temporaries"))
    vm.mem, vm.reg, vm.unique = mem, reg, unique
    vm.events = json.loads(json.dumps(p["events"]))
    vm.pc, vm.steps = p["pc"], p["steps"]
    vm.reads, vm.writes = [], []
    vm.cache.clear()
    return vm.pc
