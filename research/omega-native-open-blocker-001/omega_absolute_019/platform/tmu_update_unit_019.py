"""Compile the exact upstream update helper and minimal candidate; no VM claim."""
import argparse, difflib, hashlib, json, re, subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

PIN='55bfbc737a1e3dd316d18436425b745e63a57ff60c213dc53556c11e3adea959'
def run(source, patch=None):
    raw=source.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=PIN:
        raise ValueError('not the pinned Debian qemu_11.1.4+ds.orig.tar.xz sh_timer.c')
    text=raw.decode()
    previous='    s->old_level = s->int_level;\n    s->int_level = new_level;'
    if text.count(previous)!=1:
        raise ValueError('unexpected source update')
    new=text.replace(previous,'    s->old_level = new_level;')
    pattern=r'static void sh_timer_update\(SHTimerState \*s\)\n\{.*?\n\}'
    harness=r'''
#include <stdio.h>
#define TIMER_TCR_UNIE (1<<5)
typedef struct { int int_level, old_level; unsigned tcr; int irq; } SHTimerState;
static unsigned edges;
static void qemu_set_irq(int pin, int level) {
    (void)pin;
    edges++;
    printf("%d",level);
}
HELPER
static void sample(SHTimerState *s) {
    sh_timer_update(s);
    printf(":%d:%d:%u\n",s->int_level,s->old_level,edges);
}
int main(void) {
    SHTimerState s={0};
    s.int_level=1; sample(&s);        /* model callback records underflow */
    s.tcr=TIMER_TCR_UNIE; sample(&s);
    sample(&s);                      /* duplicate update must not refire */
    s.tcr=0; sample(&s);
    s.tcr=TIMER_TCR_UNIE; sample(&s);
    s.int_level=0; sample(&s);        /* TCR write zero clears the latch */
    return 0;
}
'''
    found={}
    with TemporaryDirectory() as tmp:
        d=Path(tmp); c=d/'fixture.c'; binary=d/'fixture'
        for label,blob in [('original',text),('candidate',new)]:
            snippets=re.findall(pattern,blob,flags=re.S)
            if len(snippets)!=1: raise ValueError('expected exactly one helper')
            c.write_text(harness.replace('HELPER',snippets[0]))
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror',str(c),'-o',str(binary)],check=True)
            found[label]=subprocess.check_output([binary],text=True).splitlines()
    expected=[':1:0:0','1:1:1:1',':1:1:1','0:1:0:2','1:1:1:3','0:0:0:4']
    if found['candidate']!=expected or found['original']==expected:
        raise ValueError('unexpected helper outcomes')
    if patch:
        diff=''.join(difflib.unified_diff(text.splitlines(keepends=True),
                     new.splitlines(keepends=True),'a/hw/timer/sh_timer.c','b/hw/timer/sh_timer.c'))
        patch.write_text(diff)
    return dict(scope='EXTRACTED_CALLBACK_IN_C_HARNESS_NOT_REBUILT_QEMU', input_sha256=PIN,
                rows=['overflow_pending_masked','unmask','redundant','mask','unmask_again','clear'],
                expected=expected,trace=found)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('source',type=Path); p.add_argument('--patch',type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.source,a.patch),indent=2,sort_keys=True))
