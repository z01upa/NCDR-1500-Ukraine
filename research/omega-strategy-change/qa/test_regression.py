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
        (('verification_basis','structural_receipt'), '0'*64, 'changed baseline: structural_receipt'),
        (('verification_basis','legacy_receipt'), '1'*64, 'changed baseline: legacy_receipt'),
        (('verification_basis','autonomous_v2_unchanged_sha256'), '2'*64, 'changed baseline: autonomous_v2'),
        (('verification_basis','closure_input_zips','VALIDATOR_V2'), '3'*64, 'changed validator origin'),
        (('resources','MP0','s8_iof_il_link_verified'), True, 'MP0:unproved linkage'),
        (('resources','IL','within_address_channel'), True, 'IL:address scope'),
        (('resources','PDX','staging_replay'), 'full', 'PDX:staging scope'),
        (('resources','FEA','dependencies'), ['MP0'], 'FEA:dependencies'),
        (('resources','PDX','dependencies'), ['CTY','CTY'], 'PDX:dependencies'),
        (('resources','IOF','dependencies'), ['RD','S8','IL','CT'], 'IOF:dependencies'),
        (('resources','IL','dependencies'), ['RD','IOF','S8','MP0'], 'IL:dependencies'),
        (('resources','FEA','acceptance_test'), ' ', 'FEA:acceptance_test'),
        (('resources','PDX','remaining_blocker'), '', 'PDX:remaining_blocker'),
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
print('PASS: original plus 22 targeted negative cases; no FEA rebuild')
