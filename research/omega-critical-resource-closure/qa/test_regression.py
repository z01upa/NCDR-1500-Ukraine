"""Run with the same arguments as regression.py (without --rebuild)."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import shutil
import subprocess
import sys

prior, matrix = map(Path, sys.argv[1:])
entry = Path(__file__).with_name('regression.py')

def run(root, doc, expected=None):
    r = subprocess.run([sys.executable, '-I', '-S', '-B', str(entry), str(root),
                        str(doc)], capture_output=True, text=True, timeout=20)
    if expected is None:
        if r.returncode or 'pinned synthetic evidence only' not in r.stdout:
            raise RuntimeError(r.stderr)
    elif not r.returncode or 'ValueError: '+expected not in r.stderr:
        raise RuntimeError((expected, r.stderr))

run(prior, matrix)
with TemporaryDirectory() as tmp:
    root = Path(tmp)
    doc = root/'matrix.json'
    for keys, value, error in [
        (('resources','FEA','new_structural'), True, 'FEA:new_structural'),
        (('resources','CT','old_strict'), True, 'CT:old_strict'),
        (('resources','PDX','native_accepted'), 0, 'PDX:native_accepted'),
        (('resources','RD','full_compile_verified'), True, 'RD:full_compile_verified'),
        (('native',), False, 'native'),
        (('build_proof',), '15-feature', 'stale synthetic build proof'),
        (('release',), 'GO', 'premature promotion')]:
        obj = json.loads(matrix.read_bytes())
        part = obj
        for key in keys[:-1]:
            part = part[key]
        part[keys[-1]] = value
        doc.write_text(json.dumps(obj))
        run(prior, doc, error)
    doc.write_text('{"native":0,'+matrix.read_text().strip()[1:])
    run(prior, doc, 'duplicate JSON field')
    for folder in ['factory', 'fea']:
        shutil.copytree(prior/folder, root/folder)
    altered = root/'fea/extended.py'
    altered.write_bytes(altered.read_bytes()+b' ')
    run(root, matrix, str(altered))
print('PASS: original plus nine targeted negative cases; no FEA rebuild')
