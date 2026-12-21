# MAP FACTORY v2.2 LAB: наскрізне відтворення

База 612bca6181f3af04b43d6548c45cf0c4675837d2. BASE вказує на робочу копію з історичними модулями та новою omega_absolute_027. Python 3.11+, SQLite incremental BLOB та WAL, Pillow для PNG, libgeos_c для H26, pyosmium для PBF. W має бути приватним новим каталогом із достатнім місцем. Не публікувати архів, бінарні виходи або домашні адреси. © OpenStreetMap contributors, ODbL 1.0.

~~~sh
export OMEGA_BASE="$BASE" OMEGA026_BASE="$BASE"
P="$BASE/research/omega-native-open-blocker-001/omega_absolute_027"
F="$P/master/factory_027.py"
# XML = точний історичний DUAL-SOURCE.osm; ZIP = точний H26-архів, не сучасний PBF.
python3 -B "$F" "$BASE" source-build "$XML" h26 "$W/a.NON_DRIVABLE" --layout a --archive "$ZIP" > "$W/a.json"
python3 -B "$F" "$BASE" source-build "$XML" h26 "$W/b.NON_DRIVABLE" --layout b --archive "$ZIP" > "$W/b.json"
A="$W/a.NON_DRIVABLE/physical.NON_DRIVABLE/cohort.NON_DRIVABLE"
B="$W/b.NON_DRIVABLE/physical.NON_DRIVABLE/cohort.NON_DRIVABLE"
G="$W/a.NON_DRIVABLE/qualified.sqlite"
X=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["edition_pin"])' "$W/a.json")
Y=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["edition_pin"])' "$W/b.json")
python3 -B "$F" "$BASE" compare "$G" "$A" "$X" "$B" "$Y"
python3 -B "$F" "$BASE" street-view "$A" "$X" 'Харків' 'космічна вулиця' --png "$W/result.png"
python3 -B "$F" "$BASE" init "$W/store.sqlite"
python3 -B "$F" "$BASE" cache-admit "$G" "$A" "$X" "$W/store.sqlite"
python3 -B "$F" "$BASE" cache-admit "$G" "$B" "$Y" "$W/store.sqlite"
python3 -B "$F" "$BASE" cache-read "$W/store.sqlite" h26 "$Y" MP0.S5 8 8
python3 -B "$P/master/field_faults_027.py" "$BASE" "$G" "$A" "$X" "$B" "$Y"
python3 -B "$F" "$BASE" release-guard; test "$?" = 3
~~~

**build GEOMETRY OUT --layout a|b** починає з прийнятого SQLite O25. Для H26 потрібний --archive. Для сучасних профілів --historical H26.sqlite --archive H26.zip додає лише історичні власники назв з підтвердженими незміненими сегментами. Без цієї пари адресні ресурси утримуються. **source-build** для сучасних профілів приймає точний O25 виріз (10637d1d…1552), не довільний PBF/національний граф. Створення вирізу з пінованого національного джерела задокументовано в O25/026. Це не суцільне міжміське покриття.

**assemble GEOMETRY SPEC NEW.NON_DRIVABLE** повторно використовує вже збудовані компоненти. JSON SPEC має поля mp0,civic,s7,view_receipt,view_index,cells,expected. Expected містить піновані відбитки маніфестів виробників. Civic та s7 або задані, або обидва null. Для фактичних копій додати replica: {replica_dir,expected_build_pin}; для дорожнього автомата policy: {policy_receipt,content_dir,expected_policy_receipt_pin,ledger}. Compare заново читає обидві редакції.

Відбитки пакета можуть різнитися, якщо оригінальний маніфест іншого виробника має еквівалентне наповнення, але іншу серіалізацію JSON. Для повтору конкретного пакета потрібні точні байти маніфестів. Ключ покоління джерела, ключ фізичного пакета і ключ каталогу CAS не взаємозамінні.

**cache-admit** перевіряє фізичні байти й джерельні координати та зберігає кожен логічний член за SHA без другого DATA.PACK. Для збереження саме фізичного пакета натомість використати admit / verify-active. Обидві гілки користуються різними активними слотами CAS. WAL із synchronous=FULL зберігає видимість старого покоління під час запису великого наступного.

Індекс H26 не підтверджує актуальність кожного номера. Показана позиція стосується вулиці, не місця під'їзду до будинку. CLI не генерує S8, дорожні дозволи, штатний MP0, ISO, W32A, RouteCalculation або Atlas.
