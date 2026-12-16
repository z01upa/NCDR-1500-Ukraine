"""Read-only host inventory, not a Siemens lifecycle test."""
from pathlib import Path
import hashlib,json,platform,sys
def run(reference,archive):
    r=hashlib.file_digest(reference.open('rb'),'sha256').hexdigest()
    if r!='0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd':
        raise ValueError('not the pinned original BeNeLux reference')
    mount=Path('/proc/mounts')
    print(json.dumps(dict(host_os=platform.system(),machine=platform.machine(),
      optical_nodes=sorted(str(x) for n in ('sr*','cdrom','dvd') for x in Path('/dev').glob(n)),
      optical_mounts=[x.split()[1] for x in mount.read_text().splitlines() if x.split()[2] in ('udf','iso9660')] if mount.exists() else None,
      image_bytes=reference.stat().st_size,image_sha256=r,trace_archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
      native_lifecycle_test_run=False),indent=2))
if __name__=='__main__':run(*(Path(x) for x in sys.argv[1:]))
