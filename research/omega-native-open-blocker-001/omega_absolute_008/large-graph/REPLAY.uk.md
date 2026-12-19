# Широкі геометричні MP0, OMEGA 008

Це профіль **BLOCKER 001 / NO_GO**, не готова навігація. Він використовує
незмінений записувач прямих атомів MF002 і відокремлений 65-знаковий
readback; новий readback повністю переписує з OSM допустимі входження,
звіряє їх з фізичним свідком і відділяє межові закінчення від закінчень,
що виникли після локального карантину. Нових формул S5, авторських токенів,
адрес, політик доступу, поворотів і штатного маршруту не заявлено.
Еталон H26 не використовується і не змінюється.

Успадкований ліміт входу 16 MiB залишено в еталоні. Новий
вимкнений профіль має ліміт 40 MiB і вимагає точний SHA-256. Нова версія
обмежує свідчення до 300 000 фізичних рядків, розкладає їх по 4 096 записів
у канонічних приватних фрагментах і використовує незмінений ліміт
20 MiB на окремий артефакт. Ліміти контексту не є лімітами формату Siemens.
Незалежний читач зберігає лабораторну межу 128 парселів і перевіряє
16-бітні розпаковані та стиснені розміри.

Потрібні Python 3.12, точний робочий checkout
`547ae45cc486e1aa4175e2dacd371287b5d22064` і PyOsmium 4.2.0
для виділення джерельного XML. Джерело:
[Geofabrik Ukraine 2026-12-18](https://download.geofabrik.de/europe/ukraine-261218.osm.pbf),
[OpenStreetMap contributors](https://www.openstreetmap.org/copyright),
ODbL 1.0. Публікуються лише код і квитанції, не PBF, XML чи приватні реєстри.

```sh
# REPO — незмінена копія OMEGA 007; RUN — новий каталог на диску з >3 ГБ вільного місця.
B="$REPO/research/omega-native-open-blocker-001/omega_absolute_007"
curl --fail -L https://download.geofabrik.de/europe/ukraine-261218.osm.pbf -o "$RUN/ukraine.osm.pbf"
PYTHONHASHSEED=29 OSMIUM_POOL_THREADS=2 python -B "$B/osm_pbf_sparse_007.py" \
  --source "$RUN/ukraine.osm.pbf" --regions "$B/osm-controls/PBF-REGIONS.json" \
  --sha256 f2f0c87351f550609dce2a6650121c912fd4cdcf798a02aeb74b97b783244b9c \
  --output "$RUN/extract" | cmp - "$B/osm-controls/PBF-ROAD-EXTRACT.json"
OMEGA007_REPO="$REPO" python -B -m unittest -v test_large_mp0_008 test_overlap_008
for city in kryvyi-rih dnipro kharkiv-pisochyn; do
  for seed in 239 487; do
    PYTHONHASHSEED="$seed" python -B large_mp0_008.py build --repo "$REPO" \
      --config "$city.config.json" --osm "$RUN/extract/$city.roads.osm" \
      --output "$RUN/$city-$seed.NON_DRIVABLE" > "$RUN/$city-$seed.BUILD.json"
  done
  cmp "$RUN/$city-239.BUILD.json" "$RUN/$city-487.BUILD.json"
  python -B large_mp0_008.py verify --repo "$REPO" \
    --config "$city.config.json" --osm "$RUN/extract/$city.roads.osm" \
    --output "$RUN/$city-239.NON_DRIVABLE" --second "$RUN/$city-487.NON_DRIVABLE" \
    | cmp - "$city.READBACK.json"
done
```

Класифікація «широкий прямокутник» не тотожна адміністративній межі.
Імпорт з OSM містить повні ланцюжки вузлів відібраних доріг, але той
профіль не включає ways, що перетинають область без внутрішнього вузла.
Під час компіляції відкидаються входження, у яких хоча б один кінець
поза областю; відсікаються непідтримані класи, area=yes, самопосилання,
паралельні пари, неоднозначне квантування і вершини з початковим ступенем
понад 7. Якщо таке відсіювання створює тупик, це реєструється, а не
маскується штучним з'єднанням.

## Новий міжміський контроль

Прямокутник цивільних підходів Кривий Ріг–Дніпро (до західних
підходів Дніпра, не весь Дніпро) виділяється з того ж пінованого PBF.
Одна неперервна область не є гарантією зв'язності дорожнього графа.
У парах спільних входжень потрібно порівнювати ідентифікатор way і
індекс входження, вузли, кінцеву геометрію, довжину й усі фізичні копії,
а не переносити старі фізичні S5-ключі. Контроль не об'єднує MP0
і не намагається обчислити маршрут.

```sh
PYTHONHASHSEED=29 OSMIUM_POOL_THREADS=2 python -B "$B/osm_pbf_sparse_007.py" \
  --source "$RUN/ukraine.osm.pbf" --regions INTERCITY-BOX.json \
  --sha256 f2f0c87351f550609dce2a6650121c912fd4cdcf798a02aeb74b97b783244b9c \
  --output "$RUN/between-source" | cmp - BETWEEN-SOURCE.json
city=between-cities
for seed in 239 487; do
  PYTHONHASHSEED="$seed" python -B large_mp0_008.py build --repo "$REPO" \
    --config "$city.config.json" --osm "$RUN/between-source/$city.roads.osm" \
    --output "$RUN/$city-$seed.NON_DRIVABLE" > "$RUN/$city-$seed.BUILD.json"
done
cmp "$RUN/$city-239.BUILD.json" "$RUN/$city-487.BUILD.json"
python -B large_mp0_008.py verify --repo "$REPO" \
  --config "$city.config.json" --osm "$RUN/between-source/$city.roads.osm" \
  --output "$RUN/$city-239.NON_DRIVABLE" --second "$RUN/$city-487.NON_DRIVABLE" \
  | cmp - "$city.READBACK.json"
python -B overlap_008.py --repo "$REPO" \
  --left-config kryvyi-rih.config.json \
  --left-osm "$RUN/extract/kryvyi-rih.roads.osm" --left-capsule "$RUN/kryvyi-rih-239.NON_DRIVABLE" \
  --right-config between-cities.config.json \
  --right-osm "$RUN/between-source/between-cities.roads.osm" --right-capsule "$RUN/between-cities-239.NON_DRIVABLE" \
  | cmp - OVERLAP-KEYS.json
```

Негативні контроли: локальний ліміт старої лабораторної оболонки відхиляє
обидва великі міські файли, нова оболонка відхиляє неправильний SHA-256
джерела, неправильний прямокутник, повторний запис, той самий каталог
замість другого прогону, стороннє символьне посилання, підмінений
графовий ідентифікатор та неправдиву позначку штатного приймання,
навіть якщо хеші відредагованого артефакта перераховано. Змішані справжні
капсули Кривого Рогу та Дніпра також відхилено до приймання графа.

## Підтверджені результати

| Вимкнений профіль | Логічні входження | Фізичні S5 | Парселі | Взаємні копії |
| --- | ---: | ---: | ---: | ---: |
| Кривий Ріг, широкий прямокутник | 102 652 | 103 642 | 74 | 990 |
| Дніпро, широкий прямокутник | 136 856 | 138 364 | 99 | 1 508 |
| Цивільна смуга між підходами | 93 980 | 94 379 | 66 | 399 |
| Харків–Пісочин, окрема широка свіжа вибірка | 140 022 | 141 599 | 100 | 1 577 |

[Контроль перекриття](OVERLAP-KEYS.json): у Кривого Рогу і третього
прямокутника **31 076** спільних вихідних входжень. Для всіх збігаються
джерельні вузли, геометрія та довжина, але **в усіх різняться
множини фізичних ключів S5**. Збіг фізичних ключів на спільному
входженні не спостерігався. Жоден ключ не був перевикористаний.
Ширші міські збірки не мають статусу карти адміністративної території.
Нова свіжа вибірка Харкова є окремим контролем розміру, не оновленням
затвердженої лабораторної бази H26: її ребра, адресні зв'язки і ключі
не можна змішувати з попередніми.
Міжміський результат є стрес-тестом профілю, не достатнім доказом D06
для довільної території і не доказом C07 або E06.

Лабораторний граф Кривого Рогу містить 18 компонент, найбільша має 94 464
із 94 700 вершин. Із 5 607 вершин зі ступенем 1, 66 лежать на виході
до відсіченого входження і 32 отримали цей ступінь після локального
карантину. Ці категорії визначаються за OSM-входженнями; наявність шляху
на місцевості, дозвіл проїзду або працездатність маршруту не припускаються.

Детермінізм і SHA-256 зафіксовані для Python 3.12.16, zlib runtime 1.4.
Усі 9 нових unit-тестів пройшли. Мережеве джерело, лише читання оригіналів
та стан NO_GO залишено незмінними; інсталяційний ISO не створювався.

Порівняння [розмірів свідчень](SIZE-PRESSURE.json) відтворюється командою:
```sh
python -B capsule_size_008.py --repo "$REPO" \
  --kryvyi-rih "$RUN/kryvyi-rih-239.NON_DRIVABLE" \
  --dnipro "$RUN/dnipro-239.NON_DRIVABLE" | cmp - SIZE-PRESSURE.json
```
