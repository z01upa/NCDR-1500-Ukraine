from copy import deepcopy
import json
from pathlib import Path
import sys
from evidence_join import audit
if __name__=='__main__':
    cases=[json.loads(Path(p).read_text()) for p in sys.argv[1:]]
    if audit(*cases)['implicit_menu_count'] is not None:
        raise ValueError('fixture must have no menu result')
    for field,value in [('owner',0),('iof_sha256','0'*64),('accessor_out16',2),
                        ('implicit_expansion_entered',True)]:
        inputs=deepcopy(cases)
        inputs[-1][field]=value
        try:audit(*inputs)
        except ValueError:pass
        else:raise ValueError('accepted mutation: '+field)
    print('4 invalid receipt substitutions rejected')
