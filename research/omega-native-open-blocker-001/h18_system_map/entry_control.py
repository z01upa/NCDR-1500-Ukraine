"""Make H17 exact boundary a fail-closed regression, not a boot claim."""
import hashlib,json,runpy,sys
from pathlib import Path

def run(entry,decoded,vm_dir):
    if hashlib.sha256(entry.read_bytes()).hexdigest()!='d72eb151e91198726c580294a52720d943073d3a0b8ead4982ba295fd923a0eb':
        raise ValueError('unexpected H17 probe source')
    receipt=runpy.run_path(str(entry))['run'](decoded,vm_dir)
    observed=[(p['alias_mapped'],p['pc'],p['steps'],p['stop']) for p in receipt['probes']]
    expected=[(False,'0x8c1f3d4a',10,'external control transfer ac1f3d54'),
              (True,'0xac1f3d5e',15,'mmio_store_stopped_0xffc0000c_2B_00a5')]
    if observed!=expected:
        raise ValueError('boot prefix boundary changed, investigate instead of accepting')
    return receipt

if __name__=='__main__':
    print(json.dumps(run(*(Path(x) for x in sys.argv[1:])),sort_keys=True))
