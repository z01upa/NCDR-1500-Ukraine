#!/usr/bin/env python3
"""Compare all twelve held profiles through the v1.3 CLI to their pinned v1.2 generations."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import argparse,json,os,subprocess,sys
from pathlib import Path
import map_factory_022 as f

def replay(base,hist,out):
    base=f.pinned(base)
    out.mkdir(mode=0o700,parents=False,exist_ok=False)
    p=base/f.TREE/"omega_absolute_021/integration"
    expected={}
    for k in ("LEGACY","SCALED"):
        expected.update(json.loads((p/f"REPLAY-{k}-021.json").read_text())["profiles"])
    assert sorted(expected)==sorted(f.PROFILE_IDS)
    def cli(cmd,seed):
        args=[sys.executable,"-B",str(Path(f.__file__).resolve()),"--base21",str(base),"lab","--"]
        for n in range(20,15,-1): args.extend([f"--base{n}",str(hist/f"r{n}")])
        r=subprocess.run(args+list(map(str,cmd)),capture_output=True,timeout=400,
                         env={**os.environ,"PYTHONHASHSEED":str(seed)})
        if r.returncode: raise ValueError(f"CLI failed: {cmd[0]}: {r.stderr.decode()}")
        return json.loads(r.stdout)
    ret={}
    for name,ref in sorted(expected.items()):
        dest=out/f"{name}-inputs"
        template,_,size=name.partition("-")
        cli(["seed","--template",template,"--inputs",dest]+(["--parcels",size] if size else []),103)
        stores=[out/f"{name}-{seed}.NON_DRIVABLE" for seed in (103,811)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            fs=[pool.submit(cli,["build","--inputs",dest,"--store",root],seed) for seed,root in zip((103,811),stores)]
            a,b=[x.result() for x in fs]
        assert a["generation"]==b["generation"]==ref["generation"]
        comp=cli(["compare","--store",stores[0],"--other",stores[1],"--strict-twins"],103)
        assert comp["identical"] and comp["identical_bytes"]==ref["snapshot_bytes"] and comp["after_files"]==ref["files"]
        ret[name]={"generation":a["generation"],"files":ref["files"],"bytes":ref["snapshot_bytes"]}
    return dict(schema="omega022-frozen-profiles-replay-v1",seeds=[103,811],profiles=ret,live_oem=False)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("base21","hist","out"):p.add_argument("--"+k,required=True,type=Path)
    a=p.parse_args()
    print(json.dumps(replay(a.base21,a.hist,a.out),sort_keys=True,indent=2))
