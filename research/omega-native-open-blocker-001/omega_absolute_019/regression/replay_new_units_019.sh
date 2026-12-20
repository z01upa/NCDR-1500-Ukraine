#!/usr/bin/env bash
set -euo pipefail
if (($# != 4)); then
  echo "usage: $0 REPO018 REPO017 REPO016 NEW_LOG_DIRECTORY" >&2; exit 2
fi
export OMEGA019_BASE18=$(realpath "$1")
export OMEGA019_BASE17=$(realpath "$2")
export OMEGA019_BASE16=$(realpath "$3")
export OMEGA019_P18="$OMEGA019_BASE18/research/omega-native-open-blocker-001/omega_absolute_018/provider"
export PYTHONDONTWRITEBYTECODE=1
mkdir "$4"; log=$(realpath "$4"); source_dir=$(cd "$(dirname "$0")/.." && pwd)
for seed in 557 941; do
 for spec in road:25 resources:32 navigation:20 provider:15 integration:21; do
  lane=${spec%:*}; count=${spec##*:}
  out="$log/$lane-$seed.log"
  (cd "$source_dir/$lane"; PYTHONHASHSEED=$seed python -B -Werror -m unittest discover -v) >"$out" 2>&1 ||
    { tail -80 "$out" >&2; exit 1; }
  grep -Eq "^Ran $count tests? in " "$out" && grep -qx OK "$out"
 done
done
echo '113/113 in each of two runs; no skips. Platform QTest / extracted function checked separately.'
