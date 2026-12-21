# MAP FACTORY v2.4 LAB: наскрізна збірка і приймання

Це офлайн-інструмент. Він не записує носій, не відкриває штатний Siemens і не будує автомобільний маршрут. Для відтворення потрібні Python 3.11+ із SQLite і Pillow, базова ревізія `29b423d5a8b19c26f1e965c06665a74b7aad80c8` та джерела, перевірені за інструкціями головної кампанії. Команди очікують нові вихідні каталоги або відмовляють. Розміщуйте великі дані поза Git.

- `BASE`: checkout із попередніми бібліотеками; `LANES`: корінь OMEGA 029 з каталогами `master`, `resource`, `mp0`, `nav`, `provider`; `W`: приватний робочий каталог.
- `H26_ZIP`: точний архів MF002, SHA-256 `a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36`.
- `H26_GEO`: кваліфікований O25 H26 (SQLite); `O28_BUNDLE` та `O28_PIN`: фактичний каталог і pin з `omega_absolute_028/master/build_h26_028.py`. Обидві фізичні розкладки O28 зібрано заново.
- Для кожного датованого профілю: `GEO` – пінована геометрія O25 у базовому порядку (A). `F27` – каталог O27 відповідної фізичної розкладки. `SEARCH` – вихід `resource/domains029.py`; `TYPED` – SQLite з частковими фізичними полями `mp0/dated_mp0_029.py`. `OLD_FEA` – звірена FEA O28 цього профілю, `NEW_FEA` – фізичний результат `nav/multiscale_029.py build`. Одне джерело геометрії валідне для двох фізичних розкладок. Профілі: `pisochyn`, `kharkiv`, `dnipro`, `kryvyi-rih`, `multiregion-windows`.

```bash
mkdir -p "$W"
python3 -B "$LANES/master/factory_029.py" converge-h26 \
  "$BASE" "$LANES" "$H26_ZIP" "$H26_GEO" "$O28_BUNDLE" "$O28_PIN" \
  "$W/h26-a.NON_DRIVABLE" > "$W/h26-a.json"

python3 -B "$LANES/master/factory_029.py" converge-dated \
  "$BASE" "$LANES" "$GEO" "$F27" "$SEARCH" "$TYPED" "$OLD_FEA" "$NEW_FEA" \
  "$W/region-a.NON_DRIVABLE" > "$W/region-a.json"

# Модель зв'язності; ідентичність вузлів береться з джерела, не з XY.
python3 -B "$LANES/master/factory_029.py" topology "$GEO" --fields "$TYPED"

# Після другої фізичної розкладки: порівняння справжніх номерів слотів.
python3 -B "$LANES/master/layout_keys_029.py" "$TYPED_A" "$TYPED_B" \
  "$W/region-a.NON_DRIVABLE/search-relocation.NON_DRIVABLE" \
  "$W/region-b.NON_DRIVABLE/search-relocation.NON_DRIVABLE"

# Це свідома відмова, очікуваний статус виходу – 3.
python3 -B "$LANES/master/factory_029.py" release-guard
```

У перших двох командах `snapshot.NON_DRIVABLE` є реальним приватним пакетом, який відкривається через EditionSession. H26 містить вісім основних ролей, обмежений TYP та індекс двосторонньої відповідності джерельних і фізичних ключів. Датовані пакети містять сім цілих ролей, обмежений TYP, поля MP0 і перенесений S7: останні два **не** є цілим MP0. `source-search.NON_DRIVABLE` містить базовий фізичний пошук у відповідній редакції. Судження про засвідчену фізичну відповідність, географічну досяжність і штатний дозвіл залишаються окремими.

### Зворотний пошук та відмови

```bash
DB="$W/h26-a.NON_DRIVABLE/source-locator.NON_DRIVABLE.sqlite"
DBPIN=$(sha256sum "$DB" | cut -d' ' -f1)
python3 -B "$LANES/master/factory_029.py" physical "$DB" "$DBPIN" "$O28_PIN" 34 173
python3 -B "$LANES/master/factory_029.py" source "$DB" "$DBPIN" "$O28_PIN" 4421936 0

python3 -B "$LANES/master/negative_029.py" "$BASE" "$H26_ZIP" "$H26_GEO" \
 "$O28_BUNDLE" "$DB" "$H26_LOCATOR_B" "$O28_PIN_B"
python3 -B "$LANES/master/dated_negatives_029.py" "$BASE" "$GEO" "$F27" \
 "$SEARCH" "$TYPED" "$W/region-a.NON_DRIVABLE/search-relocation.NON_DRIVABLE"
```

Другий негативний контроль розраховано на Pisochyn/A. Він змінює власні тимчасові копії, включно з фізичною метрикою і підставним записом про начебто утримане ребро. Не змінює архівні джерела чи чинний пакет. Оригінальні SIGKILL і SQLITE_FULL не перейменовані в нові результати.

Для подвійного чистого прогону повторіть обидві збірки у свіжих каталогах для A/B. Для однакової конфігурації порівняйте всі файли каталогів через `diff -qr`. Для різних конфігурацій перевірте логічний дайджест, профіль, кількість і розподіл фізичних записів і окремо зміну ключів. Виміряні час, Linux peak RSS, байти, логічні/фізичні SHA-256, перелік утримань і результати диференційного відтворення S7 двома незалежними реалізаціями збережено в `REGIONAL-BENCHMARKS-029.json`. Таблиця ролей – `FULL-RESOURCE-MATRIX-029.json`, успадковані 31 критерій/17 GATE – `MASTER-ACCEPTANCE-029.json`.

### Фінальний пошук із фізичним графічним підписом

`hydrate-dated` додає до вже прийнятої датованої збірки фактичний шар назв type195. Вхід `TYPED_PROVIDER` – пакет читання відповідної редакції з `provider/typed_physical_query_029.py verify`. Результат – один пакет без SQLite, де всі послідовності CT/CL/RT/RL/RD/TYP → S7 → S5 → S0/S2 та записи FEA прочитано фізично. Назви понад підтверджену межу у 34 байти залишаються придатними для пошуку, але не обрізаються задля створення графічного підпису.

```bash
python3 -B "$LANES/master/factory_029.py" hydrate-dated "$BASE" "$LANES" \
  "$W/region-a.NON_DRIVABLE/snapshot.NON_DRIVABLE" "$REGION_PIN" \
  "$TYPED_PROVIDER" "$TYPED_PROVIDER_PIN" "$W/region-a-labels.NON_DRIVABLE" > "$W/labels.json"

# Приклад для Pisochyn. Для іншого профілю підставте наявні місто і вулицю з його фізичного словника.
LABEL_PIN=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["final_pack_pin"])' "$W/labels.json")
python3 -B "$LANES/master/factory_029.py" lookup-graphics "$BASE" "$LANES" \
  "$W/region-a-labels.NON_DRIVABLE" "$LABEL_PIN" PISOCHYN "VESELYI LANE"
```
