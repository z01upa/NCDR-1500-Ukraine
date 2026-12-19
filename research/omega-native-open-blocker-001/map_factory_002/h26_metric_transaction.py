"""Build twice, independently audit and atomically stage exactly the H26-author lab transaction."""
from __future__ import annotations

import argparse
import ctypes
import os
from pathlib import Path
import shutil
from stat import S_ISREG
from struct import unpack_from
import subprocess
import sys
import tempfile
from types import ModuleType
from xml.etree import ElementTree as ET
import zlib

from h26_metric_readback import (
    FACTORY_BASE, H26_COMMIT, H26_PINS, H26_RECORDS, audit, canon, pretty, require,
    sha, strict_json,
)

BASE_MANIFEST_SHA = "33994208e69d99d127798e7184a386dc0741e56f62c25075288d23e843fede58"
SEARCH_SHA = "2b0d9cf5f4191bc700b7317bb36cd5bd2334f0f2367792c3922d25da0dcece5b"
WRITER = Path(__file__).resolve().with_name("h26_metric_writer.py")
SEARCH = Path(__file__).resolve().parent.parent / "h22_process" / "independent_search.py"
WRITER_MP0 = "H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab"
MP0_NAME = WRITER_MP0
TYPES = ("CL","CT","CTY","FEA","MP0","RD","RL","RT")
LOGICAL_PINS = {
    "CL":"e72d4dde0e651eb85d0fe6b5f6408468c043a7a1a91ded3f4f461d94a6773622",
    "CT":"9e2cc79b964b608e3beb01e0a0a81c21a42c835e24a5df952d4512f6d60e3e01",
    "CTY":"4705928cf468a44073f344da8a5ac8ddecc243183f3d4a0c0f5becd1fa7a40b3",
    "RD":"21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108",
    "RL":"8e4b99e86bafbb0685edcf6b1b6eefc270ee9cae8277873a93900dbf899b9bd7",
    "RT":"c3741dbf8be867e484c1f8b7434a89332248816a54fcb503409f57cc36f45c3e",
}


def read_regular(p, size=None):
    """Read a fresh regular file; refuse symbolic links and mismatched pinned lengths."""
    require(not p.is_symlink(), "refuse symlinked input " + p.name)
    fd=os.open(p,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        require(S_ISREG(st.st_mode) and (size is None or st.st_size==size),
                "not a regular file or wrong extent: "+p.name)
        b=f.read(size+1 if size is not None else -1)
    require(size is None or len(b)==size, "short or expanding input "+p.name)
    return b


def read_baseline(directory, manifest_path):
    require(directory.is_dir() and not directory.is_symlink(), "expected exact H26 resource directory")
    manifest=read_regular(manifest_path)
    require(sha(manifest)==BASE_MANIFEST_SHA, "wrong pinned H26 disabled transaction manifest")
    m=strict_json(manifest)
    require(m["schema"]=="h26-disabled-lab-transaction-v1" and m["release"]=="NO_GO"
            and m["new_crosswalk_file_sha256"]==H26_PINS["crosswalk"]
            and m["new_crosswalk_records_sha256"]==H26_RECORDS
            and not any(m[k] for k in ("drivable","installable","native_accepted","firmware_modified"))
            and m["physical_files"]==8 and set(m["resources"])==set(TYPES), "wrong baseline scope")
    resources={}
    members={}
    for k,x in m["resources"].items():
        name=x["file"]
        require(name==Path(name).name and ".NON_DRIVABLE." in name and name not in members
                and x["bound_to_mp0_sha256"]==H26_PINS["mp0"], "unsafe or stale baseline resource binding")
        members[name]=k
        resources[k]=read_regular(directory/name,x["bytes"])
        require(sha(resources[k])==x["sha256"], "changed H26 member "+k)
    require(sha(resources["MP0"])==H26_PINS["mp0"], "wrong frozen H26 MP0")
    return m,resources


def unzip_logical(buf):
    require(len(buf)>=24,"short ZIP1")
    magic,step,total,largest=unpack_from("<4sIII",buf,0)
    require(magic==b"zip\x01" and step==3072 and 94<=total<=4*1024**2,"bad ZIP1 structure")
    n=(total+step-1)//step
    start=16+4*(n+1)
    require(start<=len(buf),"truncated ZIP1 catalogue")
    points=unpack_from(f"<{n+1}I",buf,16)
    require(points[0]==start and points[-1]==len(buf),"ZIP1 extent mismatch")
    plain=[]
    for i,(a,b) in enumerate(zip(points,points[1:])):
        remaining=min(step,total-i*step)
        require(a<b<=len(buf) and b-a!=remaining,"ZIP1 has unsized raw or outside file chunk")
        d=zlib.decompressobj()
        try:
            part=d.decompress(buf[a:b],remaining+1)
        except zlib.error as e:
            raise ValueError("ZIP1 inflate failed") from e
        require(d.eof and not d.unused_data and not d.unconsumed_tail and len(part)==remaining,
                "ZIP1 stream did not exactly cover its logical extent")
        plain.append(part)
    require(largest==max(b-a for a,b in zip(points,points[1:])),"ZIP1 largest compressed span mismatch")
    return b"".join(plain),len(plain)


def fea_cells(buf):
    require(len(buf)>=100,"short FEA")
    count=unpack_from(">I",buf,88)[0]
    require(count==4 and 100+76*count<=len(buf),"FEA level count/extent")
    result=[]
    for i in range(count):
        at=100+76*i
        x,y=unpack_from(">II",buf,at+24)
        head=unpack_from(">I",buf,at+72)[0]
        end=head+10*(x*y+1)
        require(x*y==3807 and at+76<=head<end<=len(buf),"FEA level directory extent")
        entries=[unpack_from(">IIH",buf,head+k*10) for k in range(x*y+1)]
        require(entries[0][0]==end and entries[-1][0]<=len(buf) and entries[-1][1:]==(0,0)
                and all(a[0]<=b[0] and (a[0]==b[0])==(a[1]==a[2]==0)
                        and a[1]>=b[0]-a[0] for a,b in zip(entries,entries[1:])),
                "FEA level cell boundaries")
        result.append(x*y)
    return result


def load_search_oracle(path):
    raw=read_regular(path)
    require(sha(raw)==SEARCH_SHA, "wrong frozen H22 independent search oracle")
    mod=ModuleType("frozen_h22_independent_search")
    # Execute the verified bytes, not a second mutable filesystem read or a writer import.
    exec(compile(raw,str(path),"exec"),mod.__dict__)
    return mod.run


def audit_used_resources(resources, oracle):
    reports={}
    logical={}
    total=0
    for key in TYPES:
        if key=="MP0":
            continue
        data=resources[key]
        row=dict(sha256=sha(data),bytes=len(data))
        if key=="FEA":
            row.update(level_directory_cells=fea_cells(data), native_render_verified=False)
        else:
            doc,blocks=(data,0) if key=="RD" else unzip_logical(data)
            logical[key]=doc
            row.update(logical_sha256=sha(doc),zip1_blocks=blocks)
            total+=blocks
            require(row["logical_sha256"]==LOGICAL_PINS[key],"regression in "+key+" logical readback")
        reports[key]=row
    cty,cl=logical["CTY"],logical["CL"]
    require(len(cty)==450 and unpack_from("<HII",cty,84)==(3,2,450) and len(cl)==182,
            "CTY/CL extent")
    domains=(b"KHARKIV",b"PISOCHYN")
    for i,label in enumerate(domains):
        off=94+178*i
        ct_idx=unpack_from("<H",cty,off)[0]
        cl_idx,cl_name,_=unpack_from("<I36sI",cl,94+44*i)
        require(ct_idx==cl_idx==i and cty[off+34:off+70].split(b"\0")[0]==cl_name.split(b"\0")[0]==label,
                "wrong CTY/CL city ordinal or spelling")
    search=oracle(logical)
    require(set(search["domains"])=={s.decode() for s in domains} and search["canonical_city_kosmichna"]
            and search["cross_city_equal_names"]==72 and total==98
            and sum(a["rd_rows"] for a in search["domains"].values())==2976
            and sum(a["prefixes"] for a in search["domains"].values())==30170,
            "address lookup, prefix/ZIP1 coverage or Kosmichna regression")
    return dict(resources=reports, search_oracle_sha256=SEARCH_SHA,
        exact_street_keys=2976,street_prefixes=30170,zip1_readback_blocks=total,
        search=search, native_search_verified=False)


def fsync_directory(path):
    if os.name=="posix":
        fd=os.open(path, os.O_RDONLY|getattr(os,"O_DIRECTORY",0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def exclusive_rename(src,dst):
    """A single same-filesystem atomic commit that will not replace another destination."""
    if os.name=="nt":
        os.rename(src,dst)
        return
    libc=ctypes.CDLL(None,use_errno=True)
    a,b=os.fsencode(src),os.fsencode(dst)
    if sys.platform.startswith("linux") and hasattr(libc,"renameat2"):
        operation=libc.renameat2
        operation.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
        operation.restype=ctypes.c_int
        status=operation(-100,a,-100,b,1)  # AT_FDCWD, RENAME_NOREPLACE
    elif sys.platform=="darwin" and hasattr(libc,"renamex_np"):
        operation=libc.renamex_np
        operation.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_uint]
        operation.restype=ctypes.c_int
        status=operation(a,b,4)  # RENAME_EXCL
    else:
        raise OSError("no atomic no-replacement directory rename; no output was committed")
    if status:
        n=ctypes.get_errno()
        raise OSError(n,os.strerror(n),str(dst))


def _safe_rel(name):
    p=Path(name)
    return p.parts and not p.is_absolute() and all(x not in (".","..") for x in p.parts) and str(p)==name


def atomic_stage(out, files):
    require(out.name.endswith(".NON_DRIVABLE") and out.parent.is_dir() and not out.parent.is_symlink(),
            "output must be a fresh .NON_DRIVABLE directory under a regular existing parent")
    require(files and all(_safe_rel(name) and type(blob) is bytes for name,blob in files.items()),
            "unsafe output file map")
    require(not os.path.lexists(out), "refuse to overwrite any existing output, including a symlink")
    working=Path(tempfile.mkdtemp(prefix=".mf002-stage-",dir=out.parent))
    try:
        for name,data in sorted(files.items()):
            path=working/name
            path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL
            with os.fdopen(os.open(path,flags,0o600),"wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        seen={str(p.relative_to(working)) for p in working.rglob("*") if p.is_file()}
        require(seen==set(files) and all(read_regular(working/key,len(value))==value
                                       for key,value in files.items()),"staged byte readback failed")
        for d,_,_ in os.walk(working,topdown=False):
            fsync_directory(d)
        exclusive_rename(working,out)
    except BaseException:
        shutil.rmtree(working,ignore_errors=True)
        raise
    # Commit happened. Report any later durability error as an already committed output, never unlink it.
    try:
        fsync_directory(out.parent)
    except OSError as e:
        raise OSError(e.errno, f"transaction directory committed; parent durability check failed: {e}", str(out)) from e


def compose_payload(base, resources, files_after, verified, address, independent_runs):
    new,rebound,prov=files_after
    mp0_pin=sha(new)
    require(verified["exact_h26_inputs"] and verified["input_sha256"]==H26_PINS and
            verified["output_mp0_sha256"]==mp0_pin and verified["rebound_crosswalk_sha256"]==sha(rebound)
            and verified["provenance_rows_sha256"]==sha(canon(prov)) and verified["repeated_mp0_bytes_equal"],
            "resource rebind requires independent exact-H26 audit")
    address=dict(address,schema="map-factory-002-bound-resource-readback-v1",
        previous_mp0_sha256=H26_PINS["mp0"],bound_to_mp0_sha256=mp0_pin,
        bound_crosswalk_sha256=sha(rebound),release="NO_GO")
    release=dict(schema="map-factory-002-h26-disabled-metric-transaction-v1",
        base_commit=FACTORY_BASE, authored_input_commit=H26_COMMIT, old_manifest_sha256=BASE_MANIFEST_SHA,
        exact_source_sha256=H26_PINS["source"], old_mp0_sha256=H26_PINS["mp0"], mp0_sha256=mp0_pin,
        old_crosswalk_sha256=H26_PINS["crosswalk"], rebound_crosswalk_sha256=sha(rebound),
        unchanged_crosswalk_records_sha256=H26_RECORDS, metrics_provenance_rows_sha256=sha(canon(prov)),
        independent_readback_sha256=sha(pretty(verified)), address_audit_sha256=sha(pretty(address)),
        compiler_invocations_fresh_directories=independent_runs,
        repeated_mp0_bytes_equal=True, physical_files=8, release="NO_GO",
        installable=False, drivable=False, native_accepted=False, firmware_modified=False,
        iso_created=False, live_provider_claim=False, synthetic_route_characteristics_written=False,
        private_paths_do_not_publish=True, resources={})
    files={}
    for k in TYPES:
        old=base["resources"][k]
        name,physical=(MP0_NAME,new) if k=="MP0" else (old["file"],resources[k])
        key="disabled/"+name
        require(key not in files and old["sha256"]==sha(resources[k]),"baseline resource drift")
        files[key]=physical
        release["resources"][k]=dict(file=key,sha256=sha(physical),bytes=len(physical),
            derived_from_h26_member_sha256=old["sha256"], reused_h26_bytes=k!="MP0",
            bound_to_mp0_sha256=mp0_pin)
    files["proof/READBACK.json"]=pretty(verified)
    files["proof/RESOURCE-REBIND.json"]=pretty(address)
    files["private/FINAL-CROSSWALK.private.json"]=rebound
    files["private/S5-PROVENANCE.NON_DRIVABLE.private.json"]=canon(dict(
        schema="map-factory-002-h26-private-s5-provenance-v1", source_sha256=H26_PINS["source"],
        mp0_sha256=mp0_pin, rows_sha256=sha(canon(prov)),
        columns=["parcel","s5_ordinal","source_occurrence_sha256","verified_lab_s5_word","evidence_level"],
        rows=prov, release="NO_GO", drivable=False, installable=False))+b"\n"
    files["H26-MAP-FACTORY-002-MANIFEST.json"]=pretty(release)
    return files,release


def run(o):
    require(o.output.name.endswith(".NON_DRIVABLE") and not os.path.lexists(o.output),
            "output must be a new .NON_DRIVABLE transaction directory")
    old_manifest=o.manifest or o.h26_directory/"H26-LAB-MANIFEST.json"
    base,resources=read_baseline(o.h26_directory,old_manifest)
    address=audit_used_resources(resources,load_search_oracle(o.search_oracle))
    source,cross=map(read_regular,(o.source,o.crosswalk))
    require(sha(source)==H26_PINS["source"] and sha(cross)==H26_PINS["crosswalk"], "exact OSM/final crosswalk pins required")
    if o.new_mp0 is not None or o.repeat_mp0 is not None:
        require(o.new_mp0 is not None and o.repeat_mp0 is not None and not o.new_mp0.samefile(o.repeat_mp0),
                "provide two physically independent build output files")
        new,again=map(read_regular,(o.new_mp0,o.repeat_mp0))
        built_here=0
    else:
        with tempfile.TemporaryDirectory(prefix="h26-mf002-") as temp:
            outputs=[]
            for run_no in ("build-A","build-B"):
                fresh=Path(temp)/run_no
                args=[sys.executable,"-B",str(WRITER),str(o.source),
                      str(o.h26_directory/base["resources"]["MP0"]["file"]),str(o.crosswalk),str(fresh)]
                if o.reader is not None:
                    args.extend(("--reader",str(o.reader)))
                if o.library is not None:
                    args.extend(("--library",o.library))
                proc=subprocess.run(args,capture_output=True,text=True,check=False)
                require(proc.returncode==0, "independent compiler invocation failed: "+proc.stderr.strip()[-1200:])
                outputs.append(read_regular(fresh/WRITER_MP0))
            new,again=outputs
        built_here=2
    verified,rebound,prov=audit(source,resources["MP0"],new,cross,again)
    files,release=compose_payload(base,resources,(new,rebound,prov),verified,address,built_here)
    atomic_stage(o.output,files)
    return release


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("source","h26_directory","crosswalk","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--manifest",type=Path,help="default: H26-LAB-MANIFEST.json in h26_directory")
    p.add_argument("--reader",type=Path,help="exact independent reader path for compiler")
    p.add_argument("--library")
    p.add_argument("--search-oracle",type=Path,default=SEARCH)
    p.add_argument("--new-mp0",type=Path,help="reuse prior builds; both paths are required and must not alias")
    p.add_argument("--repeat-mp0",type=Path)
    a=p.parse_args(argv)
    try:
        print(pretty(run(a)).decode("ascii"),end="")
    except (ValueError,KeyError,TypeError,IndexError,OSError,ET.ParseError) as e:
        p.exit(2,f"BLOCKED: {e}\n")


if __name__=="__main__":
    main()
