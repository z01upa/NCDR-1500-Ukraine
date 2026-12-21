# OMEGA 026: відтворення доповнення

Потрібен точний checkout з опублікованим `b27d33a686edad8e7ce63d74c699a480a9f6f0ba`
на батькові `733822af890e0636ee65020ea46c6a6c63a920cf`. Виходи
створювати в окремому приватному каталозі. Не публікувати SQLite, вихідний
PBF, ROM, оригінальні носії, зібрані лабораторні карти чи SDK.

```sh
C=research/omega-native-open-blocker-001/omega_absolute_026/completion
python3 -B "$C/acceptance/reconcile_026.py" "$BASE"
(cd "$C" && sha256sum -c SHA256-MANIFEST.txt)
```

## H26: нейтральна розкладка та незалежна форматна перевірка

Використати власний дозволений точний `DUAL-SOURCE.osm`, а не сучасний
виріз Харкова. Перевірити SHA-256
`a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741`.
Виконувати з каталогу репозиторію; `PRIVATE` має існувати й бути порожнім.

```sh
export OMEGA_BASE="$BASE" OMEGA026_BASE="$BASE"
P="$BASE/research/omega-native-open-blocker-001"
M="$P/omega_absolute_025/master/master_cli.py"
G="$P/omega_absolute_025/geometry/bench_geometry.py"
python3 -B "$M" source-import --source "$H26" \
  --manifest "$P/omega_absolute_023/integration/H26-SOURCE-MANIFEST-023.json" \
  --store "$PRIVATE/H26.SOURCE.NON_DRIVABLE"
python3 -B "$M" source-index "$PRIVATE/H26.SOURCE.NON_DRIVABLE" > "$PRIVATE/index.json"
I=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["index"])' "$PRIVATE/index.json")
python3 -B "$G" --one "$I" "$PRIVATE/h26.sqlite" h26
python3 -B "$G" --one --layout xy-reverse "$I" "$PRIVATE/reverse.sqlite" h26
python3 -B "$C/acceptance/layout_compare.py" "$PRIVATE/h26.sqlite" "$PRIVATE/reverse.sqlite"
OMEGA026_GEOMETRY_SQLITE="$PRIVATE/h26.sqlite" python3 -B "$C/acceptance/replay_h26_fields.py"
```

Датований тест Космічної очікує 8 підтверджених S4 і 11 утриманих.
Історичний H26 на тому самому ідентифікаторі очікує 10 і 9. Різні
джерельні контексти інцидентності не є взаємозамінними: тест на поточний
профіль з історичним SQLite дає очікувану відмінність. Новий H26 тест
явно вимагає свій точний SHA, перевіряє всі 18 фізичних полів та сім
решти старих негативних і контрольних сценаріїв.
