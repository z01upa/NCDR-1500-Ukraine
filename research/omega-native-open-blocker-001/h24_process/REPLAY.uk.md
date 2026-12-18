# Відтворення H24

Запускати Python без `-O`, із PyPcode для штатних підкроків і Shapely для топологічного аудиту. `B` — каталог цього етапу; `MODULES`, `VM_FILE` та `*_DB` — локальні законно отримані, SHA-піновані ROM, інтерпретатор і оригінальні каталоги. Для ZIP1/MP0 потрібні попередні лабораторні читачі `ncdr_mac` та `tools.NCDR224_INDEPENDENT_VERIFIER` на `PYTHONPATH`, а також `h23_process`, `h22_process`, `h21_process` і `h5_factory`. Немає запису на носій.

```sh
python "$B/candidate_census.py" "$BNL_DB/BNLZ.MP0" "$BNL_DB/BNL.RD"
python "$B/cross_parcel_probe.py" "$MODULES" "$VM_FILE" "$BNL_DB"
python "$B/spatial_order.py" "$MODULES" "$VM_FILE" "$BNL_DB"
python "$B/spatial_order.py" "$MODULES" "$VM_FILE" "$SC_DB" --edition sc
python "$B/scandinavia_overlap.py" "$MODULES" "$VM_FILE" "$SC_DB"
python "$B/nearest_fallback.py" "$MODULES" "$VM_FILE" "$BNL_DB"
python "$B/internal_geometry.py" "$BNL_DB/BNLZ.MP0" "$MODULES" "$VM_FILE" --h23 "$B/../h23_process/native_address.py"
python "$B/il_graph.py" "$BNL_DB" "$CE_DB" "$SC_DB"
python "$B/il_order.py" "$MODULES" "$VM_FILE" "$BNL_DB"
python "$B/ce_exceptions.py" "$CE_DB"
python "$B/wire_audit.py" "$BNL_DB/BNLZ.MP0" "$CE_DB/CEZ.MP0" "$SC_DB/SCZ.MP0" "$FR_MP0" "$DE_MP0" "$IT_MP0" "$ES_PT_MP0" "$UK_IE_MP0" "$EU_MP0"
python "$B/stock_numeric_controls.py" "$MODULES" "$VM_FILE" "$BNL_DB/BNLZ.MP0" --narrow "$BNL_DB/BNLZ.MP0" "$CE_DB/CEZ.MP0" "$SC_DB/SCZ.MP0" "$FR_MP0" "$DE_MP0" "$IT_MP0" "$ES_PT_MP0" "$UK_IE_MP0" "$EU_MP0"
```

Авторський контроль: спершу відтворити канонічні джерело, незалежний crosswalk і логічний RD за [H22](../h22_process/README.uk.md), потім виконати `build_binding.py` і `typed_reissue.py --private-output` з [H23](../h23_process/README.uk.md). Порівняти квитанції з відповідними пінованими оригіналами, не використовувати підмінені входи. Хеші всіх шести входів піновані в `house_topology.py`.

```sh
python "$B/house_topology.py" "$DUAL_SOURCE" "$DUAL_MP0" "$DUAL_RD" "$DUAL_CROSSWALK" "$DUAL_RD_BINDINGS" "$DUAL_TYPED" "$KH_BOUNDARY" "$PISO_BOUNDARY"
```

Піновані базові імена додаткових MP0: `FALLZ.MP0`, `GALLZ.MP0`, `IZ.MP0`, `SPZ.MP0`, `UKZ.MP0`. `EUZ.MP0` є окремим раніше витягнутим набором, запуску оновлення не було.

Публікуються лише програми, агреговані квитанції та хеші. Приватні поадресні зв’язки, OEM-байти або образи не включаються. Дані OSM: © OpenStreetMap contributors, [ODbL](https://www.openstreetmap.org/copyright).
