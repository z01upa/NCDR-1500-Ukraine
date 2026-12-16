"""Regression at the actual v2 CLI; all supplied MAP FACTORY sources must be trusted."""
import argparse
import json
import subprocess
import sys
from pathlib import Path

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inputs',nargs=10,type=Path)
    a=p.parse_args()
    args=list(map(str,a.inputs))
    prefix=[sys.executable,'-I','-S','-B',str(Path(__file__).with_name('portable_verify.py'))]
    def run(inputs,rc,message=None,extra=()):
        q=subprocess.run(prefix+inputs+list(extra),capture_output=True,text=True)
        if q.returncode!=rc or (message and message not in q.stderr):
            raise ValueError(q.stderr.strip() or q.stdout.strip())
        return q
    positive=json.loads(run(args,0).stdout)
    release=json.loads(run(args,3,extra=['--release']).stdout)
    if positive!=release or release['release']!='NO_GO' or release['native_accepted']!=0:
        raise ValueError('release unexpectedly changed')
    wrong=args.copy()
    wrong[1]=args[0]
    run(wrong,2,'missing or shadowed dependency: gate')
    wrong=args.copy()
    wrong[7]=str(a.inputs[9]/'RECEIPT.json')
    run(wrong,2,'foreign proof revision')
    print(json.dumps(dict(verify=0,release=3,negative_dependency=2,negative_source_index=2,
                          structural=positive['structural_resource_types'],native=0,status='NO_GO'),indent=2))

if __name__=='__main__':
    main()
