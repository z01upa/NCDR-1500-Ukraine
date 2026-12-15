"""NEXUS structural build. Exact reconstruction is mandatory before laboratory use."""
import argparse, json, os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
MP0 = 'Address.NON_DRIVABLE_FIXTURE.mp0lab'


def bind(stage, baseline, replicas, options):
    from atlas_job import canon, footprint, need, sha
    inv = json.loads((stage/'Transaction.json').read_bytes())
    prior = inv.pop('transaction')
    files = footprint(stage)
    del files['Transaction.json']
    need(prior == sha(canon(inv)) and files == inv['files'] and inv['release']=='NO_GO',
         'baseline footprint differs')
    atlas = stage/'Map.ATLAS_LAB_ONLY'
    core = atlas/'core.LAB_ONLY'
    report = json.loads((core/'REPORT.json').read_bytes())
    resources = footprint(core/'resources')
    need(resources == report['hashes'] and resources[MP0] == inv['grid']['mp0']
         and report['revision'] == inv['grid']['revision'], 'mixed map revision')
    physical = replicas.audit((core/'resources'/MP0).read_bytes())
    components = dict(source=inv['source'], revision=report['revision'], resources=resources,
                      detached={p:h for p,h in files.items() if '.DETACHED_ONLY/' in p},
                      baseline=prior)
    receipt = dict(schema='NEXUS/1', components=components, scope=sha(canon(components)),
                   replica_audit=physical, config=options, release='NO_GO',
                   native_acceptance=False, incomplete=inv['incomplete'],
                   implementation={p.name:sha(p.read_bytes()) for p in
                                   (HERE/'nexus.py',baseline,Path(replicas.__file__))})
    (stage/'NEXUS.json').write_bytes(canon(receipt))
    return receipt


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('root',type=Path)
    p.add_argument('action',choices=['build','verify'])
    p.add_argument('out',type=Path)
    p.add_argument('--expect-scope')
    p.add_argument('--source',type=Path,required=True)
    p.add_argument('--source-sha256',required=True)
    p.add_argument('--city',required=True)
    p.add_argument('--profile',choices=['uk','ascii'],required=True)
    p.add_argument('--bbox',nargs=4,required=True)
    p.add_argument('--budget',type=int,default=2500)
    p.add_argument('--overrides',type=Path)
    a = p.parse_args()
    root = a.root.resolve()
    ev = root/'evidence'
    base = ev/'omega-convergence-final/factory'
    sys.path[:0] = list(map(str,[HERE.parent/'transport',base,ev/'omega-atlas/integration',
                                  ev/'omega-final/transport',root]))
    import replicas
    from transaction import publish
    from atlas_job import canon, footprint, need, sha
    need(__debug__, 'optimized execution unsupported')
    out = a.out.absolute()
    need(out.name.endswith('.MAP_LAB_ONLY') and not out.is_symlink(),'unsafe target')
    if a.action=='verify':
        need(a.expect_scope and out.is_dir(),'verify requires directory and --expect-scope')
        replicas.audit((out/'Map.ATLAS_LAB_ONLY/core.LAB_ONLY/resources'/MP0).read_bytes())
    else:
        need(not os.path.lexists(out),'target already exists')
    with tempfile.TemporaryDirectory(dir=out.parent) as d:
        stage = Path(d)/'batch.MAP_LAB_ONLY'
        args = ['--source',str(a.source),'--source-sha256',a.source_sha256,
                '--city',a.city,'--profile',a.profile,'--bbox',*a.bbox,
                '--budget',str(a.budget),'--four-levels']
        config = dict(city=a.city,profile=a.profile,bbox=a.bbox,budget=a.budget)
        if a.overrides:
            snapshot = Path(d)/'names.json'
            snapshot.write_bytes(a.overrides.read_bytes())
            config['overrides'] = sha(snapshot.read_bytes())
            args += ['--overrides',str(snapshot)]
        script = base/'transaction.py'
        subprocess.run([sys.executable,'-B',str(script),str(root),'build',str(stage),*args],
                       check=True,stdout=subprocess.DEVNULL)
        receipt = bind(stage,script,replicas,config)
        if a.expect_scope is not None:
            need(a.expect_scope == receipt['scope'],'unexpected map scope')
        if a.action=='verify':
            need(footprint(out)==footprint(stage),'rebuild differs')
        else:
            publish(stage,out)
        print(canon(dict(scope=receipt['scope'],mp0=receipt['components']['resources'][MP0],
                         release='NO_GO',receipt=sha(canon(receipt)))).decode(),end='')


if __name__ == '__main__':
    main()
