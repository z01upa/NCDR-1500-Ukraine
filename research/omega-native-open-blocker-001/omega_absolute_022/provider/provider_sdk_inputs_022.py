"""Stage immutable application sources in a fresh OEM SDK project directory.
Read-only observations of ordinary compiler/linker products; never runs a target.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

PIN = "0d7d9257dcc30aa00804a17d05b9c884ec55e854"
SOURCES = {
 "provider_stream_018.c": (18, "cef9d2dae04acdaa85563f81f105295d1b73c869c67d257143d24f2a5ed8abb2"),
 "provider_stream_018.h": (18, "fd5983a1f5a7f3cd4f316f0cc6a672b263ef51331ad26ece6850c35b451ac1ac"),
 "provider_capture_019.c": (19, "1a7e82cbaa690e9b00fde76ec2deb7f4f69f18c6e3aeb91dfa8273ce80378b5d"),
 "provider_capture_019.h": (19, "9fe882e366bbb01becc8e8ab8a3bd5523279705c29a39ee30d682cff77024193"),
 "provider_probe_wince_021.c": (21, "0dba16fb3d3b74d2601929a824ceb54e52ebdb225dc947f4daa2e652b9fad2f7"),
 "provider_rom_capture_021.c": (21, "9826e6e81ca5c010bb9cd90aa7bdc857fa6f50078bb51f430c818b32f2bf84fa"),
 "provider_rom_capture_021.h": (21, "9f367ba6c774b65f9599aba100ff99de3acef3556c8a7808161a7d9bdc755e30"),
}
EMITTER = "ba841b54ad4c33f18b5c6f56acf25bd641df84ee5d5be08e0f5fee07cf882576"
BASE = Path("research/omega-native-open-blocker-001")
NO = "BLOCKER 001 / NO_GO"

def sha(b):
    return hashlib.sha256(b).hexdigest()

def raw(path, cap=8*1024*1024):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > cap:
        raise ValueError("ordinary, bounded, non-symlink input required")
    with path.open("rb") as f:
        b = f.read(cap + 1)
    if len(b) > cap:
        raise ValueError("oversized input")
    return b

def lane(base, n):
    return Path(base) / BASE / ("omega_absolute_%03d" % n) / "provider"

def inspect_sources(base):
    result = {}
    for name, (n, expect) in sorted(SOURCES.items()):
        b = raw(lane(base,n) / name)
        if sha(b) != expect:
            raise ValueError("pinned client source mismatch: "+name)
        result[name] = b
    return result

def show(obj):
    return json.dumps(obj, indent=2, sort_keys=True)+"\n"

def stage(base, out):
    data = inspect_sources(base)
    out = Path(out)
    # Hold failed or existing outputs: never replace somebody else's directory.
    out.mkdir(exist_ok=False, parents=False)
    files = {k:sha(v) for k,v in data.items()}
    for k,v in data.items():
        with (out/k).open("xb") as fp:
            fp.write(v)
        if raw(out/k) != v:
            raise ValueError("stage readback mismatch")
    receipt = dict(schema="omega022.provider-sdk-input.v1", exact_base=PIN,
                   files=files, compile_units=sorted(k for k in files if k.endswith(".c")),
                   provided_system_headers=[], system_header_required="windows.h",
                   sdk_obtained=False, built=False, executed=False, release=NO)
    # Only this last file marks a complete staging operation.
    with (out/"SDK-INPUTS-022.json").open("x",encoding="ascii",newline="\n") as fp:
        fp.write(show(receipt))
    return receipt

def reference(base):
    name = "_omega018_provider_binary"
    path = lane(base,18)/"provider_binary_018.py"
    buf = raw(path)
    if sha(buf) != EMITTER:
        raise ValueError("wrong O18 classifier")
    # Execute only our pinned Python parser, never the image or any SDK program.
    import types
    m = types.ModuleType(name)
    sys.modules[name] = m
    exec(compile(buf,str(path),"exec"),m.__dict__)
    exp = m.export_reference(lane(base,17)/"PROVIDER-ORDINARY-APIS-017.json")
    return m,exp

def ordinary_obj(b):
    if len(b) < 20: raise ValueError("incomplete COFF compiler product")
    machine,n,_,_,_,opt,flags=struct.unpack_from("<HHIIIHH",b)
    if machine!=0x1a6 or opt or not (1<=n<=255) or flags & 0x2002 or 20+40*n>len(b):
        raise ValueError("not an ordinary SH4 COFF object")
    text=False
    for i in range(n):
        p=20+40*i
        size,off=struct.unpack_from("<II",b,p+16)
        secflags,=struct.unpack_from("<I",b,p+36)
        if size and not (secflags&0x80) and (off < 20+40*n or off+size>len(b)):
            raise ValueError("COFF section not present")
        if size and off and secflags & 0x20:
            text=True
    if not text: raise ValueError("no materialized code section")
    return {"machine":machine,"sections":n,"sha256":sha(b),"bytes":len(b)}

def products(base, source_dir, objects, exe):
    frozen=inspect_sources(base)
    for name,b in frozen.items():
        if raw(source_dir/name) != b:
            raise ValueError("source not identical to pinned client: "+name)
    expected=sorted(Path(k).with_suffix(".obj").name for k in frozen if k.endswith(".c"))
    object_rows={name:ordinary_obj(raw(objects/name)) for name in expected}
    m,exp=reference(base)
    image=m.classify(raw(exe),exp)
    ok=image["passes_static_probe_contract"] and image.get("minimum_subsystem_version")==[2,12]
    return dict(schema="omega022.provider-sdk-products.v1",objects=object_rows,
                candidate=image, passes_static_products=ok,
                proves_source_to_object_lineage=False, proves_sdk_provenance=False,
                proves_boot_or_handle=False, executed=False, release=NO)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base",required=True,type=Path)
    subs=p.add_subparsers(dest="cmd",required=True)
    st=subs.add_parser("stage");st.add_argument("fresh",type=Path)
    pr=subs.add_parser("products")
    for k in ("source","objects","exe"): pr.add_argument("--"+k,required=True,type=Path)
    a=p.parse_args()
    result=stage(a.base,a.fresh) if a.cmd=="stage" else products(a.base,a.source,a.objects,a.exe)
    print(show(result),end="")
    return 0 if a.cmd=="stage" or result["passes_static_products"] else 3

if __name__=="__main__":
    try: sys.exit(main())
    except (ValueError,OSError,struct.error) as e: sys.exit("HOLD: "+str(e))
