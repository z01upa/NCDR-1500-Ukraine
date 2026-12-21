# MAP FACTORY v2.3 LAB: від джерела до фізичних файлів і назад

Код нижче працює **лише з приватними лабораторними результатами**. Не записує носіїв і не контактує з пристроєм. Python 3.11+, SQLite, Pillow, Linux для виміру RSS. Потрібні точний архів H26 і SQLite із зазначеними SHA, а не схожа геометрія. Відновлення джерела описане у O27/master/REPRODUCE.uk.md. Для сучасних вікон використано національний PBF e08b4a8f…a881 та пінований виріз 10637d1d…1552 від 19.12.2026.

~~~sh
export OMEGA_BASE="$BASE" OMEGA026_BASE="$BASE" PYTHONDONTWRITEBYTECODE=1
H="$BASE/research/omega-native-open-blocker-001"
D="$H/omega_absolute_028"
# G = H26 SQLite 328b7370…cdb2; ARC = архів a5ffd7ad…edf36. W = новий приватний каталог.
for l in a b; do
  python3 -B "$H/omega_absolute_027/mp0/scale_fields_027.py" build "$BASE" "$G" "$W/owner-$l.NON_DRIVABLE" --layout "$l"
done
for i in 1 2; do
  l=a; [ "$i" = 1 ] || l=b
  python3 -B "$D/master/build_h26_028.py" "$BASE" "$ARC" "$G" "$W/owner-$l.NON_DRIVABLE" "$W/pass$i.NON_DRIVABLE"
done
python3 -B "$D/master/acceptance_faults_028.py" "$BASE" "$ARC" "$G" "$W/pass1.NON_DRIVABLE" "$W/faults"
A="$W/pass1.NON_DRIVABLE/a/bundle.NON_DRIVABLE"
pin=$(sha256sum "$A/OFFLINE-EDITION.json" | cut -d' ' -f1)
python3 -B "$D/master/factory_028.py" "$BASE" street "$ARC" "$G" "$A" "$pin" KHARKIV KOSMICHNA
python3 -B "$D/master/factory_028.py" "$BASE" admit "$ARC" "$G" "$A" "$pin" "$W/generations.sqlite"
python3 -B "$D/master/factory_028.py" "$BASE" release-guard; test "$?" = 3
~~~

**assemble** пакує, не зараховує критерій. **verify** перечитує кожне S5 і всі графічні комірки. **admit** робить це до зміни активного покоління та перевіряє фізичні байти під час транзакційного запису. Пошук видає вулицю і графічний якір, не автомобільну точку. Різні послідовності дельт S0/S2 можуть зберігати однакові точки: перевіряються декодовані координати, порядок гілок S4, S5, S7 і повний джерельний перехресний індекс. Історичне кодування використовується для канонічної контрольної суми лише після такої звірки.

Для кожного сучасного вікна:

~~~sh
python3 -B "$D/master/regional_master_028.py" "$BASE" "$NAME" "$GEOMETRY" "$OWNER_A" "$OWNER_B" "$W/reg-$NAME.NON_DRIVABLE"
python3 -B "$D/master/regional_graphics_read_028.py" "$BASE" "$GEOMETRY" "$NAME" "$ACTUAL_FEA" "$W/graph-$NAME.NON_DRIVABLE"
# Для міського комплекту Дніпра або Кривого Рогу:
python3 -B "$D/master/regional_civic_read_028.py" "$BASE" "$GEOMETRY" "$OWNER_A" "$EDITION_A" "$W/search-$NAME-a.NON_DRIVABLE" --street "$STREET"
~~~

Позначення регіонів: pisochyn, kharkiv, dnipro, kryvyi-rih, union (сукупність міських вікон). Перша команда перезбирає обидва набори часткових полів та звіряє їх із джерельними вершинами. Друга порівнює всі штрихи файлу з точними початковими координатами. Третя читає фізичні пошукові файли й звіряє кожен заявлений псевдонім та його S7 з реальною вулицею. Окремі процедури отримання файлів: mp0/, resources/, navigation/. Час та піковий RSS позначають ресурси окремого процесу, не суму всіх паралельних робіт.

Опубліковано код, агреговані квитанції та відбитки. Приватні адресні записи й бінарні контейнери не входять у публікацію. Географічні дані: © OpenStreetMap contributors, ODbL 1.0.
