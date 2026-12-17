"""Read-only nine-resource address preflight; never accepts a native map."""
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from address_factory.workflow import _parse_lab
from address_joint.verify import TYPES,verify
from s8.contract import read
from s8.writer import transplant_same_edge_domain

NAMES=dict(MP0='Roads.NON_DRIVABLE.mp0lab',FEA='Roads.NON_DRIVABLE.fealab',
           CTY='Place.NON_DRIVABLE.ctylogical',PDX='Places.NON_DRIVABLE.pdxlab',
           RD='Search.NON_DRIVABLE.rdlogical',
           **{k:'Search.NON_DRIVABLE.'+k.lower()+'lab' for k in ('CT','CL','RT','RL')})


def digest(value):
    return sha256(value).hexdigest()


def pinned_json(data,pin):
    if type(data) is not bytes or digest(data)!=pin:
        raise ValueError('independent review pin differs')
    def unique(pairs):
        out=dict(pairs)
        if len(out)!=len(pairs):
            raise ValueError('duplicate review key')
        return out
    result=json.loads(data,object_pairs_hook=unique)
    if type(result) is not dict:
        raise ValueError('invalid review manifest')
    return result


def exact_rows(value,width):
    if (type(value) is not list or not value or any(type(r) is not list or
            len(r)!=width or any(type(x) is not int or x<0 for x in r) for r in value)):
        raise ValueError('independent explicit rows required')
    return tuple(map(tuple,value))


def review(staged,base_manifest,base_pin,*,proposed=None,joint_manifest=None,joint_pin=None):
    """Structural eligibility only; both manifest hashes require independent custody."""
    base=pinned_json(base_manifest,base_pin)
    if (base.get('schema')!='retained-road-city-lab-transaction-v3'
            or base.get('release')!='NO_GO' or base.get('native_accepted') is not False
            or base.get('drivable') is not False or set(staged)!=set(NAMES)
            or any(type(x) is not bytes or not x for x in staged.values())
            or base.get('outputs')!={NAMES[k]:digest(v) for k,v in staged.items()}):
        raise ValueError('exact nine-resource lab baseline required')
    boxes,parcels=_parse_lab(staged['MP0'])
    rd=staged['RD']
    if len(rd)<94 or not (n:=unpack_from('<I',rd,86)[0]) or len(rd)!=94+60*n:
        raise ValueError('wrong logical RD extent')
    if any(read(p,n,n) for p in parcels):
        raise ValueError('baseline must contain zero S8')
    report=dict(baseline_manifest_sha256=base_pin,parcels=len(parcels),rd_ordinals=n,
                structural_candidate=False,native_accepted=False,release='NO_GO')
    if proposed is None and joint_manifest is None and joint_pin is None:
        return report
    plan=pinned_json(joint_manifest,joint_pin)
    if (set(plan)!={'base_manifest_sha256','pins','s8','il'}
            or plan['base_manifest_sha256']!=base_pin or set(proposed or {})!=set(TYPES)
            or any(type(x) is not bytes or not x for x in proposed.values())
            or proposed['RD']!=rd or proposed['TYP'][:84]!=rd[:84]):
        raise ValueError('future review is not bound to the staged baseline')
    changed_boxes,changed=_parse_lab(proposed['MP0'])
    if changed_boxes!=boxes:
        raise ValueError('physical parcel domain differs')
    revision=(rd,proposed['IOF'])
    for old,new in zip(parcels,changed,strict=True):
        if old!=new:
            transplant_same_edge_domain(new,old,n,n,source_revision=revision,target_revision=revision)
    receipt=verify(proposed,pins=plan['pins'],reviewed_s8=exact_rows(plan['s8'],4),
                   reviewed_il=exact_rows(plan['il'],3),check_logical_headers=True)
    if not receipt['explicit_owners']:
        raise ValueError('no reviewed explicit intersection owners')
    return dict(report,structural_candidate=True,detached_joint=receipt)


def main(argv=None):
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('baseline',type=Path)
    p.add_argument('reviewed_receipt_sha256')
    p.add_argument('--proposed-dir',type=Path,help='directory with exactly MP0, RD, TYP, IOF, IL')
    p.add_argument('--joint-manifest',type=Path,help='detached independently reviewed plan')
    p.add_argument('--joint-pin',help='independently obtained SHA-256 of the reviewed plan')
    a=p.parse_args(argv)

    def read_exact(directory,names):
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError('exact regular files required')
        entries={x.name:x for x in directory.iterdir()}
        if set(entries)!=set(names) or any(x.is_symlink() or not x.is_file() for x in entries.values()):
            raise ValueError('exact regular files required')
        return {name:entries[name].read_bytes() for name in names}

    flags=(a.proposed_dir,a.joint_manifest,a.joint_pin)
    if any(x is not None for x in flags) and not all(x is not None for x in flags):
        p.error('--proposed-dir, --joint-manifest and --joint-pin must be supplied together')
    try:
        base=read_exact(a.baseline,[*NAMES.values(),'CITY-TRANSACTION.json'])
        staged={k:base[v] for k,v in NAMES.items()}
        kwargs={}
        if a.proposed_dir is not None:
            if (a.joint_manifest.is_symlink() or not a.joint_manifest.is_file()
                    or a.joint_manifest.resolve().is_relative_to(a.proposed_dir.resolve())):
                raise ValueError('detached regular joint manifest required')
            kwargs=dict(proposed=read_exact(a.proposed_dir,TYPES),
                        joint_manifest=a.joint_manifest.read_bytes(),joint_pin=a.joint_pin)
        result=review(staged,base['CITY-TRANSACTION.json'],a.reviewed_receipt_sha256,**kwargs)
    except (OSError,ValueError) as exc:
        p.error(str(exc))
    print(json.dumps(result,sort_keys=True,indent=2))


if __name__=='__main__':
    main()
