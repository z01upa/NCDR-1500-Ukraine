"""Transactional geometry-only build for arbitrary OSM XML. Never creates navigation media."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

import osm_lab

LAB_SUFFIX = '.GEOMETRY_ONLY'
MANIFEST = 'LAB_REVISION.json'
INPUT = 'source.osm'
BINARY = 'Region.NON_DRIVABLE_FIXTURE.mp0lab'


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def canonical(obj: dict) -> bytes:
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + '\n').encode()


def validate_release_dir(out: Path) -> None:
    if not out.name.endswith(LAB_SUFFIX) or out.is_symlink():
        raise ValueError(f'a non-symlink {LAB_SUFFIX} output directory is required')


def validate_inputs(raw: bytes, source_sha: str, bbox: list[str], budget: int) -> dict:
    if not re.fullmatch(r'[a-f0-9]{64}', source_sha) or digest(raw) != source_sha:
        raise ValueError('input OSM SHA-256 mismatch')
    return dict(source_sha256=source_sha, bbox=bbox, initial_partition_budget=budget)


def write_new(path: Path, data: bytes) -> None:
    with path.open('xb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def receipt(inputs: dict, report: dict) -> dict:
    return dict(schema='ncdr-region-geometry-v1', inputs=inputs, report=report, gates={
        'STRUCTURAL_READBACK': 'PASS', 'NATIVE_REGISTRATION': 'UNPROVEN_ON_THIS_REVISION',
        'NATIVE_ADDRESS_ROUTE': 'UNPROVEN_ON_THIS_REVISION', 'NATIVE_TRANSPORT': 'NOT_ENCODED',
        'GUIDANCE': 'UNPROVEN_ON_THIS_REVISION', 'OPTICAL_MEDIA': 'NOT_CREATED',
    }, driving=False, release='NO_GO')


def verify(base: Path, out: Path, raw: bytes, inputs: dict) -> dict:
    if not out.is_dir() or any(p.is_symlink() or not p.is_file() for p in out.iterdir()):
        raise ValueError('missing or unsafe staged files')
    names = {p.name for p in out.iterdir()}
    if names != {INPUT, BINARY, MANIFEST}:
        raise ValueError('unexpected or absent file in geometry revision')
    if (out / INPUT).read_bytes() != raw:
        raise ValueError('staged OSM mismatch')
    _, report = osm_lab.run(base, raw, inputs['bbox'], out/BINARY, inputs['initial_partition_budget'])
    expected = receipt(inputs, report)
    if (out / MANIFEST).read_bytes() != canonical(expected):
        raise ValueError('staged manifest disagrees with independent readback')
    return expected


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('base', type=Path)
    ap.add_argument('mode', choices=['build', 'verify', 'metric-build', 'metric-verify', 'confluence-build', 'confluence-verify', 'confluence-transport-audit', 'confluence-city-acceptance', 'confluence-resource-stage', 'confluence-resource-verify'])
    ap.add_argument('out', type=Path)
    ap.add_argument('--source', required=True, type=Path)
    ap.add_argument('--source-sha256', required=True)
    ap.add_argument('--bbox', nargs=4, required=True, metavar=('W', 'S', 'E', 'N'))
    ap.add_argument('--budget', type=int, default=2500)
    ap.add_argument('--resume', action='store_true')
    ap.add_argument('--geometry-base', type=Path)
    ap.add_argument('--geometry-sha256')
    ap.add_argument('--metric-base', type=Path)
    ap.add_argument('--metric-sha256')
    ap.add_argument('--geometry-receipt-sha256')
    ap.add_argument('--confluence-receipt-sha256')
    ap.add_argument('--confluence-sha256')
    ap.add_argument('--fea-lab',type=Path)
    ap.add_argument('--pair-lab',type=Path)
    ap.add_argument('--pair-lab-sha256')
    ap.add_argument('--address-lab', type=Path)
    ap.add_argument('--address-lab-sha256')
    ap.add_argument('--resource-stage', type=Path)
    ap.add_argument('--city-base', type=Path)
    ap.add_argument('--detail', action='store_true')
    ap.add_argument('--require-release', action='store_true')
    a = ap.parse_args()
    try:
        raw = a.source.read_bytes()
        inputs = validate_inputs(raw, a.source_sha256, a.bbox, a.budget)
        if (a.pair_lab is None)!=(a.pair_lab_sha256 is None) or (a.pair_lab and not a.address_lab):
            raise ValueError('pair requires pinned pair and address manifests')
        if a.fea_lab and a.mode not in ('confluence-resource-stage','confluence-resource-verify') and a.resource_stage is None:
            raise ValueError('diagnostic graphics require a resource stage')
        if (a.address_lab is None) != (a.address_lab_sha256 is None):
            raise ValueError('address lab and external manifest pin required together')
        if a.address_lab is not None and a.mode not in ('confluence-resource-stage','confluence-resource-verify') and a.resource_stage is None:
            raise ValueError('address lab requires a resource stage')
        if a.resource_stage is not None and a.mode != 'confluence-city-acceptance':
            raise ValueError('resource stage inspection only applies to city acceptance')
        if a.mode in ('confluence-resource-stage','confluence-resource-verify'):
            if a.require_release:
                raise ValueError('detached staging can never authorize release')
            from lab_resource_stage import from_args
            sys.stdout.buffer.write(canonical(from_args(a, inputs, canonical, write_new)))
            return 0
        if a.city_base is not None:
            raise ValueError('city base only applies to resource staging and verification')
        if a.mode == 'confluence-city-acceptance':
            from lab_city_acceptance import from_args
            result=from_args(a, raw, inputs)
            if a.resource_stage is not None:
                from lab_resource_stage import from_args as inspect_resources
                args=argparse.Namespace(**vars(a))
                args.mode='confluence-resource-verify'
                args.city_base=a.out
                args.out=a.resource_stage
                result['detached_offline_resources']=inspect_resources(args,inputs,canonical,write_new)
            sys.stdout.buffer.write(canonical(result))
            return 2 if a.require_release else 0
        if a.require_release:
            raise ValueError('release gate only applies to confluence-city-acceptance')
        if a.mode == 'confluence-transport-audit':
            from lab_transport_obligations import from_args
            sys.stdout.buffer.write(canonical(from_args(a, raw, inputs)))
            return 0
        if any((a.geometry_receipt_sha256,a.confluence_receipt_sha256,a.confluence_sha256,a.detail)):
            raise ValueError('transport receipt pins only apply to confluence-transport-audit')
        if a.mode.startswith('confluence-'):
            from lab_confluence import from_args
            sys.stdout.buffer.write(canonical(from_args(a, raw, inputs, canonical, write_new)))
            return 0
        if a.metric_base is not None or a.metric_sha256 is not None:
            raise ValueError('metric pins only apply to confluence modes')
        if a.mode.startswith('metric-'):
            if a.geometry_base is None or a.geometry_sha256 is None:
                raise ValueError('metric experiment requires external geometry base and hash')
            from lab_metric import from_args
            sys.stdout.buffer.write(canonical(from_args(a, raw, inputs, canonical, write_new)))
            return 0
        if a.geometry_base is not None or a.geometry_sha256 is not None:
            raise ValueError('geometry pins only apply to metric modes')
        validate_release_dir(a.out)
        if a.mode == 'verify' or (a.resume and a.out.exists()):
            result = verify(a.base, a.out, raw, inputs)
        else:
            if a.out.exists():
                raise ValueError('output already exists; use --resume to re-read and verify it')
            tmp = Path(tempfile.mkdtemp(dir=a.out.parent, prefix='.'+a.out.name+'.staging-'))
            try:
                artifact, report = osm_lab.run(a.base, raw, a.bbox, None, a.budget)
                write_new(tmp/INPUT, raw)
                write_new(tmp/BINARY, artifact)
                write_new(tmp/MANIFEST, canonical(receipt(inputs, report)))
                result = verify(a.base, tmp, raw, inputs)
                tmp.rename(a.out)
            finally:
                if tmp.is_dir():
                    shutil.rmtree(tmp)
        sys.stdout.buffer.write(canonical(result))
        return 0
    except (OSError, ValueError, KeyError, ArithmeticError, osm_lab.ET.ParseError) as exc:
        print(f'LAB BLOCKED: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
