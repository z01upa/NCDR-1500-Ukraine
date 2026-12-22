"""Verify the ten independent user-provided O30 modules. No media or isolated control is native evidence."""
import argparse, ast, hashlib, json, os, re, stat, subprocess, sys, zipfile
from pathlib import Path, PurePosixPath
def sha(b): return hashlib.sha256(b).hexdigest()
def run(archives, scratch, published, map_factory):
    archives,scratch,published,map_factory=map(Path,(archives,scratch,published,map_factory))
    records=[]; scratch.mkdir(parents=True,exist_ok=True)
    for path in sorted(archives.glob('OMEGA_030_*.zip')):
        rec={'archive':path.name,'sha256':sha(path.read_bytes()),'tests':[]}
        records.append(rec)
        with zipfile.ZipFile(path) as z:
            entries=z.infolist(); names=[e.filename for e in entries]
            if len(names)!=len(set(names)) or sum(e.file_size for e in entries)>20_000_000: raise ValueError('unsafe archive')
            files={}
            for e in entries:
                p=PurePosixPath(e.filename)
                if p.is_absolute() or '..' in p.parts or '\\' in str(p) or stat.S_ISLNK(e.external_attr>>16): raise ValueError('unsafe member')
                if not e.is_dir(): files[p]=z.read(e)
            root=min((n for n in files if n.name=='SHA256-MANIFEST.txt'),key=lambda n:len(n.parts))
            covered=set(); mismatches=[]
            for line in files[root].decode().splitlines():
                if not line.strip(): continue
                h,n=re.fullmatch(r'([a-fA-F0-9]{64})\s+\*?(.+)',line).groups()
                q=root.parent/PurePosixPath(n)
                if q in covered or '..' in q.parts or q.is_absolute() or q not in files or sha(files[q])!=h.lower(): mismatches.append(str(q))
                covered.add(q)
            scripts=[n for n in files if n.suffix=='.py']; unverified=[str(n) for n in scripts if n not in covered]
            rec.update(files=len(files),verified_manifest_members=len(covered)-len(mismatches),manifest_failures=mismatches,uncovered_code=unverified,code_parsed=len([ast.parse(files[n]) for n in scripts]))
            if mismatches or unverified: continue
            work=scratch/path.stem
            for n,b in files.items():
                dst=work/n;dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(b)
            here=work/root.parent
        env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1','PYTHONNOUSERSITE':'1'}
        for seed in (17,97):
            checks=[]
            if sorted(here.glob('test*.py')): checks.append(('unittest',[sys.executable,'-B','-m','unittest','discover','-s','.','-p','test*.py'],False))
            if (here/'priority.py').is_file(): checks.append(('pinned_public_aggregate',[sys.executable,'-B','priority.py',str(map_factory.resolve()/'metric_exception_audit.json')],True))
            if (here/'study.py').is_file(): checks.append(('pinned_public_aggregates',[sys.executable,'-B','study.py','--source-dir',str(map_factory.resolve())],True))
            if (here/'analyze_counts.py').is_file(): checks.append(('archived_S4_aggregate',[sys.executable,'-B','analyze_counts.py'],True))
            for label,cmd,isjson in checks:
                p=subprocess.run(cmd,cwd=here,env={**env,'PYTHONHASHSEED':str(seed)},capture_output=True,timeout=90)
                text=(p.stdout+p.stderr).decode(errors='replace');parsed=re.search(r'Ran (\d+) tests?',text)
                row={'type':label,'seed':seed,'exit':p.returncode,'unittests':int(parsed.group(1)) if parsed else None}
                if not p.returncode and isjson: row['result_json_sha256']=sha(json.dumps(json.loads(p.stdout),sort_keys=True,separators=(',',':')).encode())
                if p.returncode: row['error_class']=text.rstrip().splitlines()[-1].split(':')[0][:80]
                rec['tests'].append(row)
    result={'scope':'independent controls, not O30 campaign completion or Siemens evidence','origin':'Owner ChatGPT Library, matched title and pinned file version at retrieval','archive_count':len(records),'archives':records}
    published.write_text(json.dumps(result,indent=2)+'\n')
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(x) for x in ('archives','scratch','published','map_factory')];run(**vars(p.parse_args()))
