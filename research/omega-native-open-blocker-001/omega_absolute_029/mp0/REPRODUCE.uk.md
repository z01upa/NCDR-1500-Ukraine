# OMEGA 029, агент 3: відтворення

Python ≥3.11, SQLite, `zip`, для точного пошуку країною `osmium-tool`. Команди запускаються з цієї директорії. `B` — checkout із базою 29b423d5a8b19c26f1e965c06665a74b7aad80c8, `D` — приватний каталог п'яти відтворених O25 geometry DB (`pisochyn-a.sqlite`, `kharkiv-a.sqlite`, `dnipro-a.sqlite`, `kryvyi-rih-a.sqlite`, `multiregion-windows-a.sqlite` + receipts `*-a.json`). Прив'язка до exact bytes обов'язкова. Інша/новіша геометрія відхиляється. `H` — pinned H26 geometry DB (SHA 328b7370…0cdb2), `Z` — MF002-архів точного crosswalk, `N` — Ukraine 19 Dec national PBF (SHA e08b4a8f…53a881), `W` — нова приватна робоча директорія. Геодані й пооб'єктні результати не публікуються.

```sh
set -eu
mkdir -p "$W"
P="$B/research/omega-native-open-blocker-001/omega_absolute_026/completion/navigation"
G="$D/multiregion-windows-a.sqlite"
python3 -B benchmark_029.py "$B" "$D" "$W" --workers 2 > "$W/dated-builds.json"
for r in a b; do
  python3 -B dated_mp0_029.py build "$B" "$H" "$r" "$W/h26-$r.NON_DRIVABLE.sqlite" > "$W/h26-$r.json"
done
python3 -B "$P/joint_rules_026.py" "$B" "$G" --private-ledger "$W/union-rules.jsonl" > "$W/union-rules-summary.json"
python3 -B "$P/joint_rules_026.py" "$B" "$H" --private-ledger "$W/h26-rules.jsonl" > "$W/h26-rules-summary.json"
python3 -B historical_029.py "$B" "$Z" "$H" "$W/h26-rules.jsonl" "$W" > "$W/historical.json"
python3 -B stock_short_029.py "$B" "$W" > "$W/stock_shapes.json"
python3 -B e5_review_029.py "$B" "$G" "$W/union-rules.jsonl" "$W" > "$W/e5.json"
python3 -B missing_relation_029.py "$B" "$N" "$D" "$W" "$(command -v osmium)" > "$W/source_dependencies.json"
for r in a b; do
  python3 -B arm_join_029.py "$B" "$G" "$W/multiregion-windows-$r.NON_DRIVABLE.sqlite" "$W/union-rules.jsonl" "$W/union-armtrace-$r.NON_DRIVABLE.sqlite" > "$W/union-armtrace-$r.json"
  python3 -B arm_join_029.py "$B" "$H" "$W/h26-$r.NON_DRIVABLE.sqlite" "$W/h26-rules.jsonl" "$W/h26-armtrace-$r.NON_DRIVABLE.sqlite" > "$W/h26-armtrace-$r.json"
done
python3 -B controls_029.py "$B" "$D/pisochyn-a.sqlite" "$W/pisochyn-a.NON_DRIVABLE.sqlite" "$W" > "$W/negative.json"
```

Standalone: `dated_mp0_029.py verify BASE GEOMETRY PARTIAL.NON_DRIVABLE.sqlite` rederives typed foreign collisions, source provenance, physical bounds, both ends, side flags, slots, metrics, reciprocal placements, and all holds. The independent verification uses prior MF002 coordinate reading and the separate O27 metric computation. Reported benchmark times/RSS vary by machine; identical canonical input gives byte-identical output on the measured runtime. A logical SHA compares A and B; their different physical SHA distinguishes relocation from logical change. The resource/provider/navigation lanes separately consume these exact partial bytes. No ISO or firmware action.

Малий фрагмент та групу суміжних парселей можна зібрати з тих самих пінованих даних. Відбір вимагає обох домів у вибраній області; він не перетворює зовнішню межу на внутрішній перехід.
```sh
for n in 1 5; do for r in a b; do
  python3 -B dated_mp0_029.py build "$B" "$D/pisochyn-a.sqlite" "$r" "$W/pisochyn-$n-$r.NON_DRIVABLE.sqlite" --parcels "$n" > "$W/pisochyn-$n-$r.json"
done; done
# Optional: consolidate the aggregates without publishing the private ledgers.
mkdir -p "$W/public"
cp "$W/dated-builds.json" "$W/public/DATED-MP0-BUILDS-029.json"
cp "$W/historical.json" "$W/public/HISTORICAL-UNRESOLVED-123.json"
cp "$W/stock_shapes.json" "$W/public/STOCK-E5-SHAPE-CONTROL-029.json"
cp "$W/e5.json" "$W/public/E5-TOPOLOGY-594.json"
python3 -B lane_receipts_029.py "$B" "$W" "$W/public"
```
SHA-256 краще перевіряти окремо для коду, результатної логіки та фізичної редакції; час повторної збірки не є детермінованим полем квитанції.
