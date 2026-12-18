# H25 · Відтворення

Використайте точну канонічну, а не альтернативну транзакцію H23. Для власних входів спочатку виконайте [відтворення джерела й логічних таблиць H22](../h22_process/DUAL-SEARCH.uk.md), [збірку H23](../h23_process/PHYSICAL-PACK.uk.md) та `build_binding.py` / `typed_reissue.py --private-output` за [інструкцією H24](../h24_process/REPLAY.uk.md). Не публікуйте приватні входи й виходи. Потрібні Python 3, PyPcode і, для геометрії адрес, Shapely; штатні контроли потребують локально наявного незміненого NavigationRem та оригінальних ресурсів.

Позначення: `B` — каталог H25; `GRAPH`, `RD`, `TYPED` — точні відповідники канонічного H23; `READER` — версія NCDR224, яку пінує H23. `PRIVATE` — новий локальний каталог робочих результатів. `PYTHONPATH` для штатних процедур має містити `h23_process` та PyPcode; для IL також `h24_process` і попередні незалежні ZIP1-читачі.

```sh
(cd "$B" && python -B -m unittest -v test_s7_parcel_lab test_numeric_author test_house_geometry test_detached_transaction)
python "$B/author_s7.py" "$GRAPH" "$READER" "$RD" "$TYPED" "$PRIVATE/S7.json"
python "$B/s7_parcel_lab.py" "$GRAPH" "$RD" "$TYPED" "$READER"
python "$B/s7_native.py" "$MODULES" "$VM_FILE" "$BNL_DB/BNLZ.MP0" --author "$PRIVATE/S7.json" --author-sha256 2301d676af5d862c385fd28856dffc3ad5b3ecfde2282e60e5c432786e53c920 --graph "$GRAPH" --typed "$TYPED" --reader "$READER"
python "$B/native_numeric_author.py" "$MODULES" "$VM_FILE"
python "$B/numeric_order_counterexample.py" "$MODULES" "$VM_FILE"
python "$B/numeric_original_order_counterexample.py" "$MODULES" "$VM_FILE" "$BNL_DB/BNLZ.MP0"
python "$B/house_source_audit.py" "$DUAL_SOURCE" "$GRAPH" "$RD" "$CROSSWALK" "$RD_SIDECAR" "$TYPED" "$KH_BOUNDARY" "$PISO_BOUNDARY"
```

Для окремого вимкненого із перевіркою походження комплекту див. [DETACHED-TRANSACTION](DETACHED-TRANSACTION.uk.md). Штатним кодом виконують лише зафіксовані підпроцедури з явно заданими вхідними даними та власними робочими буферами. Не виконуються штатна реєстрація, файловий провайдер, `SetDestination` або встановлення носія. Не запускати з `python -O` (контролі містять assertions).
