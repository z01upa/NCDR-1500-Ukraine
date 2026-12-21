# OMEGA 028: пошук у фізичних ресурсах. Тільки LAB / NON_DRIVABLE

**Два окремі результати.** Для двох цілих лабораторних MP0 історичного H26 зібрано й прочитано фізичні CT, CL, RT, RL, CTY (ZIP1) та RD (прямий файл). Інший результат стосується датованих Дніпра й Кривого Рогу: незалежні авторські домени дають такі самі шість пошукових файлів і окремий фізичний S7, прив’язаний до S5/S0 OMEGA 027. Це **не** цілий датований MP0. В обох випадках перші 84 байти пошукових файлів є відкритим авторським маркуванням LAB із прив’язкою до редакції, а не полями штатного видання.

Для H26 обидва відновлені MP0 мають ті самі впорядковані координати S0/S2 та побайтово однакові усі решта секцій парселів. Упаковка і фізичні зміщення можуть відрізнятись. Межі всіх 2 976 RD виведено із фактичних кінців їхніх S5. Після формування тріїв незалежний читач O18 обходить CT, CL, індивідуальні корені RT та слоти RL; далі перевіряються власник RD, кожний S7 і координати обох кінців кожного S5 (локальний S0 або зовнішній S2). Сусідній графічний споживач використовує ті самі RD з тією самою редакцією MP0. Пошуковий індекс історичних номерів не є доказом фізичного S8.

Для датованих доменів джерела **різні**: полігон населеного пункту OSM (`place=city`) та адміністративний полігон громади (`boundary=administrative; admin_level=7`). Допускається лише повна впорядкована лінія шляху всередині **обох** полігонів; дотик до межі не допускається. Це джерельна класифікація OSM, не сертифікація юридичних меж. Записи прив’язані до номера і версії відношень; пошукові ключі нові, окремі для кожного міста. Графічна близькість, рамка профілю або однакова назва не є правилом власності. Потрібні допустиме явно надане `name:en`, одна однозначна зв’язна група джерельних способів написання, повне фізичне покриття її допущених ways. Шляхи без допустимого англомовного написання не включаються; результат не є повним переліком вулиць міста. UTF-8 з `name` у приватній таблиці походження зберігається дослівно; його не записують у непідтверджене кодування OEM. Пошук нормалізує регістр/NFC тільки у хостовому індексі. Фізичний словник містить великі ASCII-літери джерельних `name:en`, а не вигадану транслітерацію.

## Відтворення

Усі нижчі шляхи до даних локальні й приватні. `BASE` означає checkout із незміненими бібліотеками `9fdc216319a5741e6fb004ab11736f7c62364bac`. `LANE` — цей каталог; `CO` — батьківський каталог кампанії; `W` — нова робоча директорія. Не встановлювати виходи у фізичний блок. Використано Python 3.12 / 3.13, GDAL/OGR із GEOS для перевірки цілої лінії, osmium toolkit, zlib, SQLite; відновлення приватних файлів і точні назви національного та міських профілів описані у головній інструкції.

```bash
export OMEGA026_BASE="$BASE"
P="$BASE/research/omega-native-open-blocker-001"
for x in a b; do
    MP="$TWINS/${x^^}.COMPLETE.NON_DRIVABLE.mp0lab"
    OUT="$W/$x.NON_DRIVABLE"
    python3 -B "$LANE/search028.py" build --repo "$BASE" --archive "$H26ZIP" --mp0 "$MP" --layout "$x" --out "$OUT"
    pin=$(sha256sum "$OUT/SEARCH.json" | cut -d' ' -f1)
    python3 -B "$LANE/search028.py" verify --repo "$BASE" --archive "$H26ZIP" --mp0 "$MP" --digest "$pin" --out "$OUT"
    python3 -B "$LANE/h26_names028.py" "$BASE" "$H26GEO" "$H26ZIP" "$MP" "$OUT" "$pin"
done
python3 -B "$LANE/faults028.py" "$BASE" "$H26ZIP" "$TWINS/A.COMPLETE.NON_DRIVABLE.mp0lab" "$W/a.NON_DRIVABLE" "$W/b.NON_DRIVABLE"

# Найменше вивантаження меж з чотирма точними source relations та всіма їх залежностями.
echo "e08b4a8f88711aea8d8c9fa89b4eb161708c79a9290e30a6aee5cf748853a881  $NATIONAL" | sha256sum -c
export OSMIUM_POOL_THREADS=2
osmium getid --add-referenced "$NATIONAL" r1017311 r1821193 r12578206 r12617747 -o "$W/domains.osm.pbf"
osmium check-refs -r "$W/domains.osm.pbf"
osmium export --geometry-types polygon --attributes type,id,version --show-errors "$W/domains.osm.pbf" -o "$W/domains.geojson"
pin=f218f5f1f91fcd9680e09af0c484284e74bfeeac97e3bc163f13c33221e50d44
echo "$pin  $W/domains.geojson" | sha256sum -c
# D містить піновані O25 SQLite; FIELDS — виходи O27 scale_fields_027.py build для цих SQLite.
for n in dnipro kryvyi-rih; do for x in a b; do
    OUT="$W/$n-$x.NON_DRIVABLE"
    common=(--repo "$BASE" --profile "$n" --geometry "$D/$n.sqlite" --fields "$FIELDS/$n-$x.NON_DRIVABLE" --boundary "$W/domains.geojson" --boundary-sha "$pin" --out "$OUT")
    /usr/bin/python3 -B "$LANE/regional028.py" build "${common[@]}" --layout "$x"
    cert=$(sha256sum "$OUT/EDITION.json" | cut -d' ' -f1)
    /usr/bin/python3 -B "$LANE/regional028.py" verify "${common[@]}" --pin "$cert"
done; done
/usr/bin/python3 -B "$LANE/regional_checks028.py" "$BASE" "$W" "$FIELDS"
```

Застосунки можуть один раз відкрити `lookup028.StreetSearch(repo,directory,edition_pin,fields)` та багато разів викликати `find(city,street)`; результат містить ключі сегментів для підсвічування, але забороняє маршрутну точку. Відсутність фізичного збігу позначає лише межу цієї вибірки.

**Статус випуску: BLOCKER 001 / NO_GO.** Сирі OSM, приватні таблиці, вхідні архіви, інсталяційні носії не публікуються. Джерело: © OpenStreetMap contributors (ODbL 1.0), знімок Geofabrik 2026-12-19T21:20:56Z; це не офіційне схвалення дорожніх умов.
