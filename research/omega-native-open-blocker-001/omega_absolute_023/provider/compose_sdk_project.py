"""Stage the seven frozen probe sources inside a COPY of an OEM-generated empty
VC6 DSP/eVC3 VCP application project. Never invent a toolchain or run a project.
"""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
import json
import re
import sys
import types

ROOT = Path("research/omega-native-open-blocker-001/omega_absolute_022/provider")
MODULE = "provider_sdk_inputs_022.py"
PIN = "2772daa9f6d3d554d146e12dd0f0bafd278e647140a39a388d1270fe6f901c11"
SUB = "omega023_sources"
NO = "BLOCKER 001 / NO_GO"


def need(test, msg):
    if not test:
        raise ValueError(msg)


def digest(b):
    return sha256(b).hexdigest()


def read_plain(p, limit):
    p = Path(p)
    need(not p.is_symlink() and p.is_file(), "regular local file required")
    with p.open("rb") as f:
        b = f.read(limit + 1)
    need(len(b) <= limit, "file exceeds supported project boundary")
    return b


def frozen(base):
    raw = read_plain(base / ROOT / MODULE, 65536)
    need(digest(raw) == PIN, "O22 stager does not match its frozen source")
    m = types.ModuleType("o22_stage")
    exec(compile(raw, MODULE, "exec"), m.__dict__)
    return m


def insertion(raw, names):
    # Only the plain single-target legacy text-project dialect is supported.
    need(raw and b"\0" not in raw, "binary/UTF-16 input unsupported")
    nl = b"\r\n" if b"\r\n" in raw else b"\n"
    lines = raw.split(nl)
    need(not any(b"\r" in x or b"\n" in x for x in lines), "mixed line endings")
    tokens = [x.strip() for x in lines]
    marks = [b"# Begin Project", b"# Begin Target", b"# End Target", b"# End Project"]
    need(all(tokens.count(k) == 1 for k in marks), "one legacy project/target required")
    pos = [tokens.index(k) for k in marks]
    need(pos == sorted(pos), "project/target order invalid")
    need(b"Microsoft" in lines[0] and b"Project File" in lines[0], "expected IDE project header")
    need(not any(t.startswith((b"# Begin Source File", b"# End Source File", b"SOURCE=",
                               b"# Begin Custom Build", b"# Begin Special Build Tool"))
                 for t in tokens), "use an empty application project without custom build steps")
    need(SUB.encode() not in raw.lower(), "reserved source folder already referenced")
    nest = group = 0
    for t in tokens[pos[1]+1:pos[2]]:
        if t.startswith(b"!IF"): nest += 1
        if t.startswith(b"!ENDIF"): nest -= 1
        if t.startswith(b"# Begin Group "): group += 1
        if t == b"# End Group": group -= 1
        need(min(nest, group) >= 0, "unbalanced legacy target")
    need(not nest and not group, "target ends in conditional or group")
    need(len(names) == len(set(names)) == 7 and
         all(re.fullmatch(r"[a-zA-Z0-9_]+\.[ch]", n) for n in names),
         "expected seven pinned sources")
    chunks = []
    for name in sorted(names):
        chunks += [b"# Begin Source File", b"",
                   b"SOURCE=.\\" + SUB.encode() + b"\\" + name.encode("ascii"),
                   b"# End Source File"]
    extra = nl.join(chunks) + nl
    index = sum(len(line)+len(nl) for line in lines[:pos[2]])
    return raw[:index] + extra + raw[index:], index, len(extra)


def compose(base, template, output):
    m = frozen(Path(base))
    template, output = Path(template), Path(output)
    need(template.suffix.lower() in {".dsp", ".vcp"}, "require an OEM-generated DSP or VCP")
    # Host staging is deliberately not a new Makefile or fabricated SDK.
    raw = read_plain(template, 1024*1024)
    inputs = m.inspect_sources(base)
    result, offset, count = insertion(raw, inputs)
    output.mkdir(exist_ok=False, parents=False)
    # Only the original basename goes in the private project. No proprietary
    # template, binary, paths, credentials, or license keys belong in Git.
    source_dir = output / SUB
    manifest = m.stage(base, source_dir)
    for name, payload in inputs.items():
        need(read_plain(source_dir / name, 65536) == payload, "source verification failed")
    project = output / template.name
    with project.open("xb") as f: f.write(result)
    wire = read_plain(project, 2*1024*1024)
    need(wire == result and wire[:offset] + wire[offset+count:] == raw, "template changed outside insertion")
    cre = {
        "schema":"omega023.provider.project-composition.v1", "template_sha256":digest(raw),
        "project_sha256":digest(wire), "insertion_offset":offset,"inserted_bytes":count,
        "format":template.suffix.lower()[1:], "template_bytes_preserved":True,
        "files":manifest["files"], "translation_units":manifest["compile_units"],
        "sdk_provenance_verified":False,"built":False,"executed":False,
        "w32a_verified":False,"new_gates_promoted":[],"release":NO
    }
    # Only a completed, reread project gets a receipt.
    with (output/"PRIVATE-PROJECT-023.json").open("x",encoding="ascii",newline="\n") as f:
        f.write(json.dumps(cre,sort_keys=True,indent=2)+"\n")
    return cre


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("--base",required=True,type=Path)
    p.add_argument("--template",required=True,type=Path)
    p.add_argument("--fresh",required=True,type=Path)
    a = p.parse_args()
    try:
        print(json.dumps(compose(a.base,a.template,a.fresh),sort_keys=True,indent=2))
    except (ValueError,OSError) as ex:
        p.exit(2,"Project held: "+str(ex)+"\n")


if __name__ == "__main__":
    main()
