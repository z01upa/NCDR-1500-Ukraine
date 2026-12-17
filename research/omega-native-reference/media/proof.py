"""Read-only primary ISO9660 inventory and independent extraction crosscheck."""
import collections, hashlib, json, re, sys
from pathlib import Path
from optical_paths import read_image

iso,root=map(Path,sys.argv[1:])
d=read_image(iso)
if d['image_sha256']!='0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd':raise ValueError('reference hash')
files={k:(v['size'],v['sha256']) for k,v in d['nodes'].items() if v['kind']=='file'}
found={}
for p in root.rglob('*'):
    if p.is_symlink():raise ValueError('symlink in extraction')
    if p.is_file():
        with p.open('rb') as f:found['/'+p.relative_to(root).as_posix()]=(p.stat().st_size,hashlib.file_digest(f,'sha256').hexdigest())
if found!=files or len(found)!=113:raise ValueError('extraction differs')
abc=(root/'DB/BNL.ABC').read_bytes()
revision=abc[64:72].split(b'\0',1)[0].decode('ascii')
if not re.fullmatch(r'\d+\.\d+\.\d+',revision):raise ValueError('ABC compatibility field')
known_rm='4.4.0'
ext=collections.Counter(p.rsplit('.',1)[-1] if '.' in p.rsplit('/',1)[-1] else '<none>' for p in files if p.startswith('/DB/'))
res={k:d[k] for k in ('image_bytes','image_sha256','volume_identifier','descriptors','path_topology','ncdr_layout_indicator')}
res.update(files=len(files),independent_extraction_exact=len(found),db_extensions=dict(ext),meta_info_in_primary=any(x.lower().endswith('/metainfo.xml') for x in files),abc_compatibility_revision=revision,static_rm_reference=known_rm,static_abc_prefix_match=revision.rsplit('.',1)[0]==known_rm.rsplit('.',1)[0],DBVersion=None,stock_load=False,reopened=False,physical_toc=False,supplementary_view_audited=False,release='NO_GO')
print(json.dumps(res,sort_keys=True,indent=2))
