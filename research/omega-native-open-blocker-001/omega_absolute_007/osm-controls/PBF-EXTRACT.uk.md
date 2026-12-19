# Вибірка дорожніх OSM-даних для великих прямокутників

Джерело: [публічний знімок Geofabrik](https://download.geofabrik.de/europe/ukraine/), © [OpenStreetMap contributors](https://www.openstreetmap.org/copyright), ODbL 1.0. Файл походить із нормального публічного сервера, з метаданими знімка до **2026-12-18 21:21:19 UTC**. Точний датований файл, розмір і SHA-256 у [квитанції походження](PBF-SOURCE.json). Файл PBF, приватні робочі копії XML та авторські двійкові ресурси не в Git.

Два прямі підходи (звичайний `osmium extract complete_ways` для трьох прямокутників і одна область під явним лімітом) вичерпали доступну оперативну пам’ять. Нова реалізація використовує дисковий індекс координат libosmium, фільтрує highway до передавання у Python і зберігає в пам’яті лише відібрані способи та їхні ідентифікатори. Друга фаза читає власне записи вузлів і звіряє повноту всіх посилань. Шлях, який має хоча б один вузол у закритому прямокутнику, зберігається з усіма своїми вузлами і дорожніми тегами, навіть якщо деякі вершини лежать поза прямокутником. Це не правило включення шляхів, що перетинають прямокутник без жодної внутрішньої вершини. Relations не випускаються, полігони юридичних меж міст не використовуються.

| Прямокутник | Дорожні OSM ways | Вузли їхніх ланцюжків |
| --- | ---: | ---: |
| Харків–Пісочин | 58 135 | 265 318 |
| Дніпро | 40 487 | 213 405 |
| Кривий Ріг | 22 831 | 150 374 |

2 634 252 дорожні ways розглянуті по всьому джерелу; 629 097 унікальних вузлів реально прочитані для вибірок. Це не фізичні S5, не повна дорожня мережа по всій Україні і не маршрут. Лабораторні негативи: неправильний хеш входу, відсутній вузол, два сусідні прямокутники зі спільною межею.

```sh
# Python 3.12, pyosmium 4.2.0. RUN — новий каталог на диску з вільним
# місцем для ~2 ГБ тимчасового індексу на один процес і вихідних XML.
python -B -m unittest -v test_osm_pbf_sparse_007
PYTHONHASHSEED=29 OSMIUM_POOL_THREADS=2 python -B osm_pbf_sparse_007.py \
  --source "$PINNED_UKRAINE_PBF" --regions osm-controls/PBF-REGIONS.json \
  --sha256 f2f0c87351f550609dce2a6650121c912fd4cdcf798a02aeb74b97b783244b9c \
  --output "$RUN/extract-29" | cmp - osm-controls/PBF-ROAD-EXTRACT.json
```

Дві чисті вибірки (`PYTHONHASHSEED=29` і `97`) дали однакові байти всіх трьох XML і квитанції. Пінований старий профіль компіляції відхилив 18 223 588-байтний прямокутник Кривого Рогу на ліміті входу 16 MiB. Проміжна південна вибірка пройшла читання джерела, але була відхилена під час стадії ліміту запису окремого артефакта 20 MiB. Ліміти не змінювалися; це не обмеження формату Siemens.

Для [окремого меншого прямокутника Кривого Рогу](PBF-KRYVYI-RIH-TILE-SOURCE.json) дві чисті компіляції дали однаковий вимкнений MP0 на **22 240 логічних входжень / 22 489 фізичних S5**; незалежний читач перевірив увесь файл, 16 парселів і 249 взаємних копій. За межами залишено 1 146 входжень, ще 21 неоднозначне квантування відхилено. Немає підтвердження напрямків, доступу, поворотів, робочих адрес або маршруту. Повні великі прямокутники лишаються лише вихідними дорожніми XML.

```sh
python -B osm_pbf_sparse_007.py --source "$RUN/extract-29/kryvyi-rih.roads.osm" \
 --regions osm-controls/PBF-KRYVYI-RIH-TILE.json \
 --sha256 e141906e4c5aa10f2b3c0ed6b37b1727ad51280d71b0f3ad64ea60cd8cbb3abb \
 --output "$RUN/tile-input" | cmp - osm-controls/PBF-KRYVYI-RIH-TILE-SOURCE.json
V6="$REPO/research/omega-native-open-blocker-001/omega_absolute_006"
CFG=osm-controls/PBF-KRYVYI-RIH-TILE-CONFIG.json
SRC="$RUN/tile-input/kryvyi-rih-pbf-quarter.roads.osm"
for seed in 239 487; do
 PYTHONHASHSEED="$seed" python -B "$V6/map_factory_006.py" --repo "$REPO" \
   --config "$CFG" --osm "$SRC" --output "$RUN/tile-$seed.NON_DRIVABLE"
done
python -B "$V6/registry_readback.py" --repo "$REPO" --config "$CFG" --osm "$SRC" \
 --output "$RUN/tile-239.NON_DRIVABLE" --second "$RUN/tile-487.NON_DRIVABLE" \
 | cmp - osm-controls/PBF-KRYVYI-RIH-TILE-READBACK.json
```

Фасад 007 незалежно повторив цей більший контроль з `PYTHONHASHSEED=325` і `619`; [квитанція](PBF-KRYVYI-RIH-TILE-FACTORY-007.json) перевірила дві повні капсули, 9 артефактів і 12 ролей. Для відтворення замінити крок побудови на `python -B integration/map_factory_007.py build` із тими самими `--repo`, `--config`, `--osm` та свіжим `--output`; потім виконати `verify` з двома каталогами `--output` і `--second`.
