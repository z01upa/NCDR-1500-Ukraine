import argparse
import json
import os
import sys
from pathlib import Path
from . import __version__

def parser():
    root=argparse.ArgumentParser(prog="ncdr")
    root.add_argument("--version",action="version",version=__version__)
    root.add_argument("--evidence-dir",type=Path)
    actions=root.add_subparsers(dest="command",required=True)
    def path(group,name):
        sub=group.add_parser(name); sub.add_argument("file",type=Path); return sub
    path(actions,"inspect")
    chunk=path(actions,"blocks"); chunk.add_argument("--limit",type=int,default=200); chunk.add_argument("--offset",type=int,default=0)
    path(actions.add_parser("block").add_subparsers(dest="block_action",required=True),"inspect").add_argument("--id",type=int,required=True)
    path(actions,"verify").add_argument("--id",type=int)
    graph=actions.add_parser("graph").add_subparsers(dest="graph_action",required=True)
    v=path(graph,"validate"); v.add_argument("--block",type=int)
    v=path(graph,"inspect"); v.add_argument("--block",type=int); v.add_argument("--id")
    path(graph,"normalize")
    d=actions.add_parser("diff"); d.add_argument("file",type=Path); d.add_argument("other",type=Path); d.add_argument("--semantic",action="store_true"); d.add_argument("--limit",type=int,default=128)
    path(actions,"binary")
    path(actions,"inventory")
    i=path(actions,"import-plan"); i.add_argument("baseline",type=Path)
    w=path(actions,"modify"); w.add_argument("--output",required=True,type=Path); w.add_argument("--text",required=True)
    w.add_argument("--expected-sha256"); mode=w.add_mutually_exclusive_group(); mode.add_argument("--write",action="store_true"); mode.add_argument("--dry-run",action="store_true")
    path(actions,"evidence")
    t=actions.add_parser("test"); t.add_argument("--directory",type=Path,default=Path.cwd()/"tests")
    return root

def run(a):
    cmd=a.command
    if cmd in ("inspect","blocks","block"):
        from . import mp0
        if cmd=="inspect": return mp0.inspect(a.file)
        if cmd=="block": return mp0.block(a.file,a.id)
        if not 1<=a.limit<=1000 or a.offset<0: raise ValueError("invalid page; limit 1..1000")
        rows=mp0.blocks(a.file)
        return dict(total=len(rows),offset=a.offset,rows=rows[a.offset:a.offset+a.limit])
    if cmd=="verify":
        from .verifier import verify
        return verify(a.file,a.id)
    if cmd=="graph":
        from . import graph
        if a.file.suffix.lower()==".mp0":
            from . import mp0
            info=mp0.inspect(a.file)
            if info.get("sha256")!="73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e":
                raise ValueError("OEM graph is verified only for the original EUZ profile; use normalized graph JSON or OSM XML")
            ident=getattr(a,"block",None)
            if ident not in (None,2738):
                raise ValueError("OEM graph decoding verified only for block 2738")
            graph_data=graph.from_block(mp0.raw_block(a.file,2738),2738)
        else: graph_data=graph.load_graph(a.file)
        if a.graph_action=="normalize": return graph_data
        if a.graph_action=="validate": return graph.validate(graph_data)
        return graph.inspect(graph_data,a.id)
    if cmd=="diff":
        from .diff import byte_diff,semantic_diff
        return (semantic_diff if a.semantic else byte_diff)(a.file,a.other,a.limit)
    if cmd=="binary":
        from .binary import inspect_binary
        return inspect_binary(a.file)
    if cmd in ("inventory","import-plan"):
        from .evidence import inventory,import_plan
        return inventory(a.file) if cmd=="inventory" else import_plan(a.file,a.baseline)
    if cmd=="modify":
        from .fixture_writer import modify
        return modify(a.file,a.output,a.text,dry_run=not a.write,expected_sha256=a.expected_sha256)
    if cmd=="evidence":
        directory=a.file
        if not directory.exists(): return dict(records=[])
        if not directory.is_dir(): raise ValueError("expected evidence directory")
        records=[]
        for file in sorted(directory.glob("*.json"),key=lambda p:p.stat().st_mtime_ns,reverse=True)[:100]:
            if not file.is_symlink() and file.stat().st_size<2_000_000:
                records.append(json.loads(file.read_text(encoding="utf-8")))
        return dict(records=records)
    if cmd=="test":
        import unittest
        suite=unittest.defaultTestLoader.discover(str(a.directory))
        result=unittest.TextTestRunner(stream=sys.stderr,verbosity=1).run(suite)
        return dict(ok=result.wasSuccessful() and result.testsRun>0,tests=result.testsRun,
                    skipped=len(result.skipped),failures=len(result.failures),errors=len(result.errors))
    raise ValueError("unsupported operation")

def main():
    a=parser().parse_args()
    argv=sys.argv[1:]
    try:
        result=run(a)
        code=1 if result.get("ok") is False or result.get("valid") is False or result.get("mode")=="UNKNOWN_FORMAT" else 0
        if a.evidence_dir and a.command not in ("evidence","test"):
            from .evidence import record
            source=getattr(a,"file",None)
            if source is not None and not source.is_file(): source=None
            other=getattr(a,"other",None)
            extra={k:str(v) if isinstance(v,Path) else v for k,v in vars(a).items() if k not in ("evidence_dir","text")}
            if other and result.get("right_sha256"): extra["right_sha256"]=result["right_sha256"]
            elif other and isinstance(result.get("sha256"),list): extra["right_sha256"]=result["sha256"][1]
            out=getattr(a,"output",None)
            if out is not None and (not getattr(a,"write",False) or not out.is_file()): out=None
            record(a.evidence_dir,a.command,source,out,parameters=extra,result="PASS" if code==0 else "FAILED",
                   evidence_level="MAC_FILE_VERIFIED" if source else "NEW_MAC_TEST_VERIFIED",
                   limitations=["Static/structural inspection; vehicle routing unverified."],
                   command=["python3","-B","-m","ncdr_mac",*argv],version=__version__)
        print(json.dumps(result,ensure_ascii=False,allow_nan=False,indent=2))
        return code
    except (OSError, ValueError, KeyError, IndexError) as error:
        print(json.dumps(dict(ok=False,error=str(error),type=type(error).__name__),ensure_ascii=False))
        return 2

if __name__=="__main__":
    sys.exit(main())
