#!/usr/bin/env bash
# Exact fictional profile and persistent CLI. Never builds a medium.
set -euo pipefail
if (($# != 3)); then
  echo "usage: $0 REPO017 REPO016 NEW_PRIVATE_DIR" >&2
  exit 2
fi
r17=$(realpath "$1")
r16=$(realpath "$2")
mkdir "$3"
work=$(realpath "$3")
p=$(cd "$(dirname "$0")/.." && pwd)
cli() { python -B "$p/integration/map_factory_018.py" --base17 "$r17" --base16 "$r16" "$@"; }
cli seed --inputs "$work/inputs" >"$work/seed.json"
for seed in 437 997; do
  export PYTHONHASHSEED=$seed
  store="$work/store-$seed.NON_DRIVABLE"
  cli build --inputs "$work/inputs" --store "$store" >"$work/$seed.build.json"
  cli verify --store "$store" >"$work/$seed.verify.json"
done
cmp "$work/437.build.json" "$work/997.build.json"
cmp "$work/437.verify.json" "$work/997.verify.json"
diff -qr "$work/store-437.NON_DRIVABLE" "$work/store-997.NON_DRIVABLE"
cli build --inputs "$work/inputs" --store "$work/store-997.NON_DRIVABLE" >"$work/no-op.json"
for mode in roads addresses poi graphics invalid; do
  cp -a "$work/inputs" "$work/inputs-$mode"
done
python - "$work" <<'PY'
from pathlib import Path
import json,sys
work=Path(sys.argv[1])
changes=[
 ('roads','roads',lambda j: next(row for row in j['nodes'] if row[0]=='NORTH').__setitem__(3,150)),
 ('addresses','addresses',lambda j:j['claims'][0].__setitem__('number',102)),
 ('poi','poi',lambda j:j['categories'][0].__setitem__('name','FICTIVE CIVIC REVISION')),
 ('graphics','graphics',lambda j:j.__setitem__('label_policy','reviewed-first-word')),
 ('invalid','addresses',lambda j:j['claims'][0].__setitem__('side',1))]
for case,domain,mutate in changes:
    p=work/f'inputs-{case}'/f'{domain}.json'
    old=p.read_bytes()
    j=json.loads(old); mutate(j)
    new=(json.dumps(j,separators=(',',':'),sort_keys=True)+'\n').encode('ascii')
    assert new!=old
    p.write_bytes(new)
PY
for mode in roads addresses poi graphics invalid; do
  store="$work/edit-$mode.NON_DRIVABLE"
  cp -a "$work/store-437.NON_DRIVABLE" "$store"
  if [[ "$mode" == invalid ]]; then
    set +e; cli build --inputs "$work/inputs-$mode" --store "$store" >"$work/invalid.stdout" 2>"$work/invalid.stderr"; rc=$?; set -e
    test "$rc" = 2 && test ! -s "$work/invalid.stdout"
    diff -qr "$work/store-437.NON_DRIVABLE" "$store"
  else
    cli build --inputs "$work/inputs-$mode" --store "$store" >"$work/$mode.edit.json"
    cli verify --store "$store" >"$work/$mode.verify.json"
  fi
done
set +e; cli release-guard >"$work/release.json"; rc=$?; set -e
test "$rc" = 3
set +e
cli build --inputs "$work/inputs" --store "$work/refused.iso" >"$work/media.stdout" 2>"$work/media.stderr"
rc=$?
set -e
test "$rc" = 2 && test ! -e "$work/refused.iso" && test ! -s "$work/media.stdout"
python - "$work" <<'PY'
from hashlib import sha256
import json,sys
from pathlib import Path
w=Path(sys.argv[1])
h=lambda x:sha256(x.read_bytes()).hexdigest()
r=lambda name:json.loads((w/name).read_bytes())
first=r('437.build.json')
count=len(first['built']); assert count>=15
none=r('no-op.json')
assert none['built']==[] and len(none['reused'])==count and not none['transaction_changed']
assert first['generation']==none['generation']==none['previous_generation']
want=dict(roads=set(first['built']),addresses=set(first['built'])-{'geometry-a','geometry-b'},
    poi={'pdx-a','pdx-b','closure-a','closure-b','factory'},
    graphics={'fea-a','fea-b','closure-a','closure-b','factory'}|({'overlay'} if 'overlay' in first['built'] else set()))
events={}
for case,stages in want.items():
    event=r(f'{case}.edit.json')
    assert set(event['built'])==stages and event['previous_generation']==first['generation']
    assert len(event['built'])+len(event['reused'])==count
    events[case]=event
verification=r('437.verify.json')['result']
assert verification['live_oem'] is verification['live_atlas'] is verification['iso_created'] is False
assert verification['gates_promoted']==[]
assert all(v['cartographic_roles_read_back']==11 and v['companion_typ_read_back']
    and v['role_status']['ZONE.CFG']=='held_unresolved_not_created' for v in verification['profiles'].values())
store=w/'store-437.NON_DRIVABLE'
files={p.relative_to(store).as_posix():h(p) for p in sorted(store.rglob('*')) if p.is_file()}
receipt=dict(
    schema='omega018-independent-cli-replay-v1',status=first['status'],seed_pair=[437,997],
    scoped_to_fictional_profile=True,native_acceptance=False,iso_created=False,
    clean_stages=count,clean_files=len(files),clean_build=first,clean_file_sha256=files,
    verification_sha256=h(w/'437.verify.json'),invalid_input_rollback=True,
    guard_return_code=3, installable_path_rejected_without_output=True,noop=none,incremental=events)
print(json.dumps(receipt,sort_keys=True,indent=2))
PY
