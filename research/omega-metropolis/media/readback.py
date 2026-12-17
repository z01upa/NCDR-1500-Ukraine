"""Check two compiler receipts/assets against an independently pinned OSM source."""
import hashlib, json, re, sys
from pathlib import Path

SHA = re.compile(r"[0-9a-f]{64}\Z")
def hashfile(p):
    with p.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def inspect(path, source):
    obj = json.loads(path.read_text())
    if obj.get('status') != 'COMPLETE' or obj.get('source_sha256') != source:
        raise ValueError('failed or stale source edition')
    for key in ['config_sha256','compiler_sha256']:
        if not isinstance(obj.get(key),str) or not SHA.fullmatch(obj[key]):
            raise ValueError('invalid edition identity')
    assets = obj.get('outputs')
    if not isinstance(assets,dict) or not assets:
        raise ValueError('empty outputs')
    for key, value in assets.items():
        if not isinstance(key,str) or not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]*',key):
            raise ValueError('unapproved output path')
        p = path.parent / key
        if p.is_symlink() or not p.is_file() or hashfile(p) != value:
            raise ValueError('missing or stale output bytes')
    return obj['config_sha256'],obj['compiler_sha256'],assets

def check(source, pinned, receipt_a, receipt_b):
    if hashfile(source) != pinned:
        raise ValueError('input hash mismatch')
    if receipt_a.samefile(receipt_b) or receipt_a.parent.samefile(receipt_b.parent):
        raise ValueError('repeated run requires separate outputs')
    a = inspect(receipt_a,pinned)
    b = inspect(receipt_b,pinned)
    if a != b or any((receipt_a.parent/k).samefile(receipt_b.parent/k) for k in a[2]):
        raise ValueError('runs differ or outputs alias')
    return a[2]

if __name__=='__main__':
    _,src,pin,a,b=sys.argv
    print(json.dumps(check(Path(src),pin,Path(a),Path(b)),sort_keys=True))
