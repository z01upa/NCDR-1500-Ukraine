# Відтворення

Потрібні Python 3.11+, NumPy, вісім незмінених наявних оригінальних образів (тільки для читання). Код не завантажує і не роздає носії. Для всього циклу перевіряються точні SHA-256 носіїв; самі образи, штатні двійкові модулі й приватні авторські графи до гілки не входять.

Прив’яжіть допоміжні файли з історії репозиторію. Для `physical_witness.py` та `map_factory_length.py` можна використати базу `346f61579f44b5a87e27bd76a878626731a1cd48`; `s5_common.py` із пізнішого циклу GENESIS додається в незміненому вигляді для відтворення. Копіюйте текст скриптів, а не приватні дані.

```sh
R=research/omega-native-open-blocker-001
LAB="$R/map_factory_001"
D="$(mktemp -d)"
O="$PWD/receipts"
mkdir -p "$D"/{genesis_001,genesis_003,tools} "$O"
cp "$R/genesis_001/physical_witness.py" "$D/genesis_001/"
cp "$R/genesis_003/map_factory_length.py" "$D/genesis_003/"
cp research/NCDR-224-Dnipro-Native-S0/tools/NCDR224_INDEPENDENT_VERIFIER.py "$D/tools/"
# Для всіх восьми томів повторіть ці команди, задавши том та його оригінальний образ:
python -B "$LAB/edition_metric.py" "$ISO" "$D" "$LAB" > "$O/${VOLUME}_metric.json"
python -B "$LAB/straight_ties.py" "$ISO" "$D" "$LAB" > "$O/${VOLUME}_straight.json"
# Після восьми повних запусків:
python -B "$LAB/aggregate.py" "$O" > "$O/aggregate.json"
cmp "$O/aggregate.json" "$LAB/aggregate.json"
```

Не використовуйте `--stride` для приймання: це лише швидкий локальний контроль. Агрегатор відхиляє неповні або змішані квитанції. Ключі гірших випадків — локальні фізичні ключі конкретного видання, не авторські OSM-ідентичності.

## Незалежні вимірювання та авторський контроль

```sh
# Другий перепис прямих ребер, для кожного тому:
python -B "$LAB/mf001_units_bounds.py" "$ISO" "$D" "$LAB" > "$O/units_${VOLUME}.json"
python -B "$LAB/mf001_units_aggregate.py" "$O"/units_CD_*.json > "$O/units_aggregate.json"
cmp "$O/units_aggregate.json" "$LAB/units_aggregate.json"
# Кандидати фізичних копій без використання самого слова S5 як ключа:
python -B "$LAB/s5_endpoint_audit.py" "$BNL_ISO" --details > "$O/original_cd_7184.json"
python -B "$LAB/heldout_uk.py" "$UK_ISO" --iso-sha256 295d5c512eaba4dc8650abe24077bb3281fa0c15d7fd9ddb8f9d7ffa3d5263fb
python -B "$LAB/reciprocity_uk.py" "$UK_ISO"
python -B "$LAB/frozen_survey_uk.py" "$UK_ISO"
python -B "$LAB/rounded_minor_uk.py" "$UK_ISO"
python -B "$LAB/cross_edition_shape.py" "$BNL_ISO" "$SC_ISO"
python -B "$LAB/metric_exception_audit.py" "$BNL_ISO" "$SC_ISO" "$D/tools/NCDR224_INDEPENDENT_VERIFIER.py" "$D/genesis_003/map_factory_length.py" "$D" --compact
python -B "$LAB/mf001_s5_quant_counter.py" "$SC_ISO" "$D/tools/NCDR224_INDEPENDENT_VERIFIER.py" "$D/genesis_003/map_factory_length.py" "$D"
# Ізольовані штатні процедури: PyPcode та локальні незмінені секції $MODULES:
python -B "$LAB/native_s5_consumers.py" "$BNL_ISO" "$SC_ISO" "$D/tools/NCDR224_INDEPENDENT_VERIFIER.py" "$D/genesis_003/map_factory_length.py" "$MODULES" "$R/one_road/s4_field_291.py" "$D" "$LAB"
# Препроцесор, за наявності локального libproj:
(cd "$LAB"; python -B -m unittest -v test_h26_metric_preflight)
python -B "$LAB/h6_wire_metric_control.py" "$H6_ZIP"
python -B "$LAB/h26_metric_preflight.py" "$DUAL_SOURCE" "$H26_MP0" "$H26_CROSSWALK"
```

`H26_MP0` — оригінальний лабораторний H26 SHA-256 `824ec2a50abba48c3657e8c894bba4d16c3dcb765140dad8b2298c7e0130b642`, `H26_CROSSWALK` має бути байтово прив’язаним до нього. Не замінюйте їх раннім H6 або альтернативним знімком OSM. Не публікуйте приватний sidecar. Див. також початковий [реплей H26](../h26_process/REPLAY.uk.md).
