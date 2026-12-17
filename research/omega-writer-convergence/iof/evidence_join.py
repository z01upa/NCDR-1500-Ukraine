"""Cross-check prior authentic lab receipts without rerunning original code."""
import json
from pathlib import Path
import sys

def audit(control,explicit,implicit):
    a,b=control['explicit'],control['implicit']
    if a['rd_id']!=explicit['owner'] or b['rd_id']!=implicit['owner']:
        raise ValueError('wrong RD identities')
    if explicit['input_sha256']!={k:control['sha256'][k] for k in ('IOF','IL')} or implicit['iof_sha256']!=control['sha256']['IOF']:
        raise ValueError('different original resources')
    if implicit['rom_sha256']!=explicit['rom_sha256']:
        raise ValueError('different native text')
    if [a['offset'],a['end'],a['rows'],b['rd_id']]!=[explicit['first']['offset'],explicit['il_end'],explicit['len_trace'],explicit['first']['target']]:
        raise ValueError('explicit list disagreement')
    if implicit['accessor_return']!=b['pointer'] or implicit['accessor_out16']!=b['packed_mode'] or implicit['raw_pointer_and_word']!=[b['pointer'],b['packed_mode']]:
        raise ValueError('implicit raw metadata disagrees')
    if explicit['registered'] or implicit['registered'] or explicit['implicit_expansion_executed'] or implicit['implicit_expansion_entered']:
        raise ValueError('unexpected promotion')
    return dict(authored_protocol='NO_GO',explicit_records=explicit['len_trace'],
                implicit_raw=implicit['raw_pointer_and_word'],implicit_menu_count=None,
                stationary_sessions=0)
if __name__=='__main__':
    print(json.dumps(audit(*(json.loads(Path(p).read_text()) for p in sys.argv[1:])),indent=2))
