"""Black-box release regression for the 947b Final Execution factory CLI."""
import argparse, hashlib, json, os, subprocess, tempfile
from pathlib import Path

PIN='fedd774fd606c3acf1cd5aecb5341389685dc64e3fc537656b63a153722bbff6'
def require(cond, what):
    if not cond:
        raise ValueError(what)
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def qa(factory, source, matrix):
    require(digest(matrix)==PIN,'untrusted reference matrix')
    m=json.loads(matrix.read_bytes())
    regional=[r for r in m['original_images'] if r['id']!='CD_7190']
    rows=m['resources']
    require(len(rows)==12 and len(regional)==8,'bad scope')
    def run(rc,*args):
        proc=subprocess.run(['bash',str(factory.resolve()),'lab-final-execution',*args],
                            capture_output=True, timeout=30)
        require(proc.returncode==rc, str(proc.stderr[:300]))
        if rc==2:
            require(b'BLOCKED:' in proc.stderr,'unexpected rejection')
            return
        return json.loads(proc.stdout)
    with tempfile.TemporaryDirectory() as tmp:
        a,b=[Path(tmp)/(x+'.LAB_ONLY') for x in 'ab']
        receipt=run(0,'stage',source,a)
        require(receipt==run(0,'stage',source,b)==run(0,'verify',a)==run(3,'release',b),'inconsistent receipts')
        def snapshot(folder):
            return {p.name:digest(p) for p in folder.iterdir()}
        hashes=snapshot(a)
        require(hashes==snapshot(b),'nondeterministic transaction')
        require(receipt['mp0']==m['mp0_sha256'] and receipt['release']=='NO_GO' and not receipt['release_allowed'],'promotion or graph drift')
        single=json.loads((a/'SINGLE_REVISION.json').read_bytes())
        require(set(single['resources'])==set(rows),'resource drift')
        names=set()
        for key,row in rows.items():
            spec=single['resources'][key]
            name=spec.get('artifact')
            require(len(row['gates'])==8 and row['candidate']['present']==bool(name) and
                    bool(name)==(key not in receipt['missing']),key)
            require(all(d['db_resource_matches'][key]==1 for d in regional),key)
            if name:
                require(name not in names and spec['sha256']==hashes[name] and
                        (a/name).stat().st_size==spec['bytes']==row['candidate']['bytes'],key)
                names.add(name)
                row['candidate']['sha256']=hashes[name]
        require(len(names)==receipt['staged']==3,'artifact count')
        for name in sorted(hashes):
            p=a/name
            data=p.read_bytes()
            p.write_bytes(bytes([data[0]^1])+data[1:])
            run(2,'verify',a)
            p.write_bytes(data)
        for k in receipt['missing']:
            p=a/(k+'.lab')
            p.write_bytes((a/'CTY.lab').read_bytes())
            run(2,'release',a)
            p.unlink()
        require(snapshot(a)==hashes and run(0,'verify',a)==receipt,'restoration')
        aux={key:dict(regional_samples=sum(d['db_aux_by_extension'].get(key,0) for d in regional),
                      candidate=False,required='UNCONFIRMED',native_accepted=False)
             for key in sorted(set.union(*(set(d['db_aux_by_extension']) for d in regional)))}
        aux['VOICE']=dict(candidate=False,required='UNCONFIRMED',native_accepted=False,
                          scope='external to regional DB extension counts; no update')
        return dict(receipt=receipt,core=rows,additional=aux,reference_matrix_sha256=PIN,
                    transaction_sha256_by_file=hashes,deterministic_staging=True,
                    independent_recompilation=False,corruption_rejections=len(hashes),
                    foreign_resource_rejections=len(receipt['missing']),stock_execution=False)
if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('factory',type=Path)
    cli.add_argument('source',type=Path)
    args=cli.parse_args()
    print(json.dumps(qa(args.factory,args.source,Path(__file__).with_name('GENESIS_MATRIX.json')),indent=2,sort_keys=True))
