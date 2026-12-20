#!/usr/bin/env bash
# Actual independent CLI rebuilds, not a fake dataset or a release harness.
set -euo pipefail
if (($# != 4)); then
  echo "usage: $0 REPO018 REPO017 REPO016 NEW_PRIVATE_RUN_DIRECTORY" >&2; exit 2
fi
old18=$(realpath "$1"); old17=$(realpath "$2"); old16=$(realpath "$3")
mkdir "$4"; run=$(realpath "$4"); src=$(cd "$(dirname "$0")/.." && pwd)
cli() { python -B "$src/integration/map_factory_019.py" --base18 "$old18" --base17 "$old17" --base16 "$old16" "$@"; }
test "$(cli --version)" = 1.0.0-LAB
for profile in classic bridges terrace3 terrace4; do
  setup=(--template "$profile")
  case "$profile" in terrace3) setup=(--template terrace --parcels 3);; terrace4) setup=(--template terrace --parcels 4);; esac
  cli seed "${setup[@]}" --inputs "$run/$profile-in" >"$run/$profile.seed"
  for seed in 461 797; do
    export PYTHONHASHSEED=$seed
    cli build --inputs "$run/$profile-in" --store "$run/$profile-$seed.NON_DRIVABLE" >"$run/$profile-$seed.build"
    cli verify --store "$run/$profile-$seed.NON_DRIVABLE" >"$run/$profile-$seed.verify"
  done
  cmp "$run/$profile-461.build" "$run/$profile-797.build"
  cmp "$run/$profile-461.verify" "$run/$profile-797.verify"
  diff -qr "$run/$profile-461.NON_DRIVABLE/generations" "$run/$profile-797.NON_DRIVABLE/generations"
  cli compare --strict-twins --store "$run/$profile-461.NON_DRIVABLE" --other "$run/$profile-797.NON_DRIVABLE" >"$run/$profile.compare"
done
# Two independent processes begin with an entirely absent shared store.
s="$run/race.NON_DRIVABLE"
PYTHONHASHSEED=223 cli build --inputs "$run/classic-in" --store "$s" >"$run/race-1.build" &
p1=$!
PYTHONHASHSEED=607 cli build --inputs "$run/classic-in" --store "$s" >"$run/race-2.build" &
p2=$!
wait "$p1"; wait "$p2"
cli verify --store "$s" >"$run/race.verify"
cmp "$run/race.verify" "$run/classic-461.verify"
cli build --inputs "$run/classic-in" --store "$s" >"$run/no-op.build"
cp -a "$run/classic-in" "$run/style-in"
python - "$run/style-in/graphics.json" <<'PY'
from pathlib import Path
import json,sys
p=Path(sys.argv[1]); d=json.loads(p.read_bytes()); assert d["label_policy"]=="full-name"
d["label_policy"]="reviewed-first-word"
p.write_text(json.dumps(d,sort_keys=True,separators=(",",":"))+"\n",encoding="ascii")
PY
expect() {
  local wanted=$1 actual=0
  shift
  "$@" || actual=$?
  test "$actual" = "$wanted"
}
cp "$s/CURRENT.json" "$run/before.pointer"
expect 2 cli build --inputs "$run/style-in" --store "$s" --reserve-bytes 1152921504606846976 >"$run/low.stdout" 2>"$run/low.stderr"
test ! -s "$run/low.stdout"
grep -q 'free-space preflight' "$run/low.stderr"; cmp "$s/CURRENT.json" "$run/before.pointer"
cli verify --store "$s" | cmp - "$run/race.verify"
cli build --inputs "$run/style-in" --store "$s" >"$run/style.build"
old=$(python -c 'import json,sys; print(json.load(open(sys.argv[1]))["previous_generation"])' "$run/style.build")
now=$(python -c 'import json,sys; print(json.load(open(sys.argv[1]))["generation"])' "$run/style.build")
cli compare --store "$s" --other "$s" --generation "$old" >"$run/style.compare"
expect 2 cli prune --store "$s" --generation "$now" --apply >"$run/prune-active.stdout" 2>"$run/prune-active.stderr"
test ! -s "$run/prune-active.stdout"; test -d "$s/generations/$now"
cli prune --store "$s" --generation "$old" >"$run/prune.plan"
test -d "$s/generations/$old"
cli prune --store "$s" --generation "$old" --apply >"$run/prune.applied"
test ! -e "$s/generations/$old"; cli verify --store "$s" >"$run/post-prune.verify"
cli seed --template switchback --parcels 3 --inputs "$run/switchback-in" >"$run/switchback.seed"
cp "$s/CURRENT.json" "$run/switchback.before"
expect 2 cli build --inputs "$run/switchback-in" --store "$s" >"$run/switchback.stdout" 2>"$run/switchback.stderr"
test ! -s "$run/switchback.stdout"; grep -q 'no reviewed stable label anchor per RD' "$run/switchback.stderr"
cmp "$run/switchback.before" "$s/CURRENT.json"; cli verify --store "$s" | cmp - "$run/post-prune.verify"
expect 3 cli release-guard >"$run/release.json"
expect 2 cli build --inputs "$run/classic-in" --store "$run/forbidden.iso" >"$run/iso.stdout" 2>"$run/iso.stderr"
test ! -e "$run/forbidden.iso" && test ! -s "$run/iso.stdout"
python - "$run" <<'PY'
from hashlib import sha256
import json,sys
from pathlib import Path
p=Path(sys.argv[1]); r=lambda n:json.loads((p/n).read_bytes())
h=lambda b:sha256(b).hexdigest()
profiles={}
for k in ("classic","bridges","terrace3","terrace4"):
    c=r(f"{k}.compare"); data=r(f"{k}-461.verify"); gen=data["generation"]; res=data["result"]
    assert c["identical"] and not res["iso_created"] and not res["live_oem"] and res["native_gates_promoted"]==[]
    base=p/f"{k}-461.NON_DRIVABLE"/"generations"/gen
    files={f.relative_to(base).as_posix():h(f.read_bytes()) for f in sorted(base.rglob("*")) if f.is_file()}
    assert len(files)==c["before_files"]==c["after_files"]
    roles={edition:{"count":q["cartographic_roles_read_back"],"TYP":q["companion_typ_read_back"],
        "by_role":q["role_status"],"parcels":q["parcel_count"],"physical_s5":q["physical_s5"]}
        for edition,q in res["profiles"].items()}
    assert all(x["TYP"] and x["count"]==(9 if k=="bridges" else 11) for x in roles.values())
    profiles[k]=dict(generation=gen,files=files,verify_sha256=h((p/f"{k}-461.verify").read_bytes()),
        executed_stages=len(r(f"{k}-461.build")["built"]),role_summary=roles)
race=sorted(len(r(f"race-{i}.build")["built"]) for i in (1,2))
assert race==[0,profiles['classic']['executed_stages']]
assert not r("no-op.build")["built"] and not r("no-op.build")["transaction_changed"]
assert not r("style.compare")["identical"] and r("prune.applied")["pruned"]
assert r("post-prune.verify")["generation"]==r("style.build")["generation"]
assert r("release.json")["installable_media_permitted"] is False
receipt=dict(schema="omega019-independent-cli-v1",release="BLOCKER 001 / NO_GO",live_oem=False,
    profiles=profiles,seeds=[461,797],concurrent_new_store_stage_counts=race,no_op_rebuilt=0,
    low_space_preflight_preserved_active=True,style=r("style.build"),style_compare=r("style.compare"),
    inactive_owned_pruned=True,active_prune_refused=True,unsupported_switchback_graphics_preserved_active=True,iso_path_refused=True,release_guard_rc=3)
print(json.dumps(receipt,indent=2,sort_keys=True))
PY
