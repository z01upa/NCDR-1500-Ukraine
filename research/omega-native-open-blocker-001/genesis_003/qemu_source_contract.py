"""Cross-version audit of published QEMU SH7750 register handlers, not guest execution."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re

PINS = {
    'v10.0.13': '15af845f54d79f07443982d9cbce8eebac144e347a4bd5ea757c281b486bc3bb',
    'v11.0.0': '5956205262772a1fea0bb6967c83634c18619099dd4070549e8168f53411cb4e',
    'v11.1.3': 'd69060de8c42da410142414476e4330bbdb46bdef28a621b38249aa30af820d4',
}


def audit(path, ref):
    b=path.read_bytes()
    checksum=sha256(b).hexdigest()
    if checksum!=PINS[ref]:
        raise ValueError('wrong upstream source revision: '+ref)
    source=b.decode('utf-8')
    out={}
    for fn,keys in (
        ('sh7750_mem_writew', ('WTCSR','WTCNT','BCR2','RTCSR')),
        ('sh7750_mem_readl', ('PTEA','BCR1','PTEH','MMUCR','INTEVT')),
        ('sh7750_mem_writel', ('PTEA','BCR1','PTEH','MMUCR')),
    ):
        # Pinned snapshots use one top-level function per closing brace at column zero.
        m=re.search(r'^static [a-z0-9_]+ '+fn+r'\([^{}]*\)\s*\{(.*?)^\}',source,re.M|re.S)
        if not m:
            raise ValueError('function not found: '+fn)
        body=m.group(1)
        branches=[i for i in re.finditer(r'(?m)^    (case ([^:\n]+)|default):',body)]
        default=None
        regs={}
        for i,q in enumerate(branches):
            stop=branches[i+1].start() if i+1<len(branches) else len(body)
            body0=body[q.end():stop]
            if q.group(1)=='default':
                default={'error_access':'error_access(' in body0,'abort':'abort();' in body0}
                continue
            name=q.group(2)
            for reg in keys:
                if name == 'SH7750_'+reg+'_A7':
                    clean=[x.strip() for x in body0.splitlines() if x.strip()]
                    regs[reg]=dict(line=source[:m.start(1)+q.start()].count('\n')+1,
                        stored_or_read_from_field=bool(re.search(r'\bs->|\bmem_value\b',body0)),
                        defaulted=False,handler_first_statement=clean[0] if clean else 'fallthrough')
        if default is None:
            raise ValueError('no default branch')
        for reg in keys:
            regs.setdefault(reg,dict(line=None,defaulted=True,default_aborts=default['abort']))
        out[fn]=dict(registers=regs,default=default)
    refs=[i+1 for i,line in enumerate(source.splitlines()) if re.search(r'\bbcr1\b',line)]
    return dict(source_sha256=checksum,source=f'https://github.com/qemu/qemu/blob/{ref}/hw/sh4/sh7750.c',
                BCR1_lowercase_field_references_in_this_translation_unit=refs,handlers=out)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('sources',type=Path,help='directory with v10.0.13.c, v11.0.0.c, v11.1.3.c')
    a=p.parse_args()
    print(json.dumps(dict(scope='static selected upstream handler audit; runtime not tested here',
                    tags={ref:audit(a.sources/(ref+'.c'),ref) for ref in PINS},no_OEM_image=True),
                    sort_keys=True,indent=2))
