# Відтворення OMEGA 023

`R22` — чистий checkout `5a02c1584d0ba7ffebcbe4099cb7224b9961d958`,
`O23` — каталог цього звіту, `P=research/omega-native-open-blocker-001`.
`HIST/r05`…`r21` — піновані історичні копії, див.
[OMEGA 021](../../omega_absolute_021/regression/REPRODUCE.uk.md) та
[OMEGA 022](../../omega_absolute_022/regression/REPRODUCE.uk.md).
Використовуйте окремий локальний том із достатнім місцем, фізичні шляхи,
та нові приватні каталоги. Не додавайте картографічні джерела, ROM,
індекси SQLite або архіви до Git.

## Датоване джерело

Піновані джерела, їхні повні хеші і походження записані в
[SOURCE-PROVENANCE-023.json](SOURCE-PROVENANCE-023.json). Рухоме ім'я
`latest` не гарантує той самий файл через день; або використайте справжні
отримані точні копії, або оформіть нове покоління з новою датою і хешем.
Osmium 1.18.0 з libosmium 2.22.0; Python 3.12, PyOsmium 4.2.0.
Для відтворення зрізу з точного батьківського PBF:

```sh
osmium extract -b 36.03,49.88,36.47,50.12 --set-bounds --strategy smart \
  --option types=restriction --option complete-partial-relations=1 \
  --output-header osmosis_replication_timestamp=2026-12-19T21:20:56Z \
  -o "$PRIVATE/kharkiv-pisochyn.osm.pbf" "$PRIVATE/ukraine.osm.pbf"
osmium fileinfo -j -e "$PRIVATE/ukraine.osm.pbf"
python -B "$O23/regression/source_provenance_023.py" "$PRIVATE" "$(command -v osmium)" \
  --write-manifests "$NEW_MANIFEST_DIR"
```

У каталозі `PRIVATE` для останньої команди потрібні чотири файли з
квитанції, включно з членом `DUAL-SOURCE.osm` пінованого H26 ZIP під
іменем `H26-exact.osm`, та два оригінальні супровідні MD5 Geofabrik.
MD5 підтверджує збіг із оголошеним файлом постачальника, власний SHA‑256
фіксує саме перевірені байти. Жоден не підтверджує повноту дорожніх правил.

## Повний потоковий прогін

```sh
python -B "$O23/regression/measure_build_023.py" "$O23/integration/map_factory_023.py" \
  "$PRIVATE/kharkiv-pisochyn.osm.pbf" "$NEW_MANIFEST_DIR/kharkiv-pisochyn.osm.pbf.json" \
  "$PRIVATE/A.SOURCE.NON_DRIVABLE" --block 65536
python -B "$O23/integration/map_factory_023.py" verify --store "$PRIVATE/A.SOURCE.NON_DRIVABLE"
python -B "$O23/integration/map_factory_023.py" release-guard
```

Останній код 3 очікуваний. Аналогічно для точного H26 XML та
Люксембургу. Вимір RSS використовує пікове значення дочірнього процесу
Linux для build (не системний кеш диска). Повна інструкція по керуванню
сховищем і перевіркам збоїв — [CLI/API](../integration/MAP-FACTORY-v1.4-LAB.uk.md).

## Незмінні бази й OEM

```sh
python -B "$O23/regression/replay_profiles_023.py" \
  "$O23/integration/map_factory_023.py" "$HIST/r21" "$HIST" "$NEW_OUT" \
  "$R22/$P/omega_absolute_022/integration/PROFILES-022.json"
```

Для 1 480 тестів, еталонного ROM і BeNeLux використовуйте команди 021/022
та власні законні дані. Окремо повторити 42 суворі файли H26 на seeds
439/827 і порівняти з [SHA](H26-023.json). Повтор Lab 020 і джерельний
конвеєр 022 виміряно окремо від історичних 1 480. Перевірки 021/022
QEMU виконуйте на збірках 11.1.4 з пінованих сценаріїв 020/021; хеші
повних бінарників можуть відрізнятися, порівнюються спостереження
після вилучення лише прямо вказаних полів із хешами збірок.

[Платформа](../platform/BOARD-023.uk.md) · [SDK](../provider/PROVIDER-023.uk.md) ·
[Навігація](../navigation/NAVIGATION-023.uk.md).
