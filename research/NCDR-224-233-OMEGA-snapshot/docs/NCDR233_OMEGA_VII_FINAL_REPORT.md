# NCDR-233: FILE_EXACT доведено, семантика для автомобіля ще заблокована

**Штатний контролер Siemens проклав маршрут Дніпром за байтами нового MP0 без хостової підміни S5.** Для кожного запитаного extent звірено SHA-256 розпакованого файла та SHA-256 байтів, перечитаних із RAM на межі подачі OEM. Runtime лишається host-adapted: файл, zlib, bounded heap, single-thread lock і diagnostic sink. Параметри поки лабораторні, записані у файлі, а не дозволи для реальних доріг.

| FILE_EXACT | Фактичний результат |
|---|---|
| Старий 400-байтовий структурний MP0, без змін | OEM код 5, результат відсутній, обидва extents прочитано без змін |
| Двоблоковий 398-байтовий файл, лабораторні параметри у S5 | 10 вузлів, один міжблоковий перехід; також перевірено зворотний маршрут |
| Усі фізичні кінці S5 та відповідні S4 біти/домени переставлено | Ті самі 10 вузлів; це контроль симетричного профілю, не доказ one-way |
| Операнд S5+10 = 1 у файлі замість 50 | Ті самі вузли на простому графі; це не перевірка фізичної довжини |
| 30-блоковий файл 4981 байт | 14 вузлів, 9 переходів, 9 блоків на маршруті, 15 прочитано; 256 слотів технічного стенда, не межа магнітоли |
| Змінено S5+5 у файлі на синтетичному перехресті | 0→2→1 змінився на 0→2→4→2→1. Після перестановки S4 стара маска вже не блокувала прямий шлях; 0x08 відновив об’їзд |

Незмінні процедури: 0x03098AE8 (контролер), 0x0304DBE8 (декодер), 0x03099228 (публікація), 0x010AC75E–0x010AC768 (поворотна маска, linked addresses). Для успіхів перевірено незалежну структурну суміжність та extents. Траси й хеші: evidence/ncdr233/FILE_EXACT_PAYLOAD_PROVENANCE.json. Незмінюваний режим тепер default; --s5-mode lab-permissive потрібно явно вказати для старих дослідів NCDR-232, fallback немає.

## Напрямок, повороти, доступ і довжина

- **Біти 8/9:** 20 file-stored контролів і 2 маршрути незміненої EUZ. У тестовому ABI bit8 створює кандидата для фізичного кінця 0, bit9 для кінця 1 (0x010AAB2E/0x010AAB50). При одному активному біті обидва порядки запиту можуть повернути 0, але порядок сирих рядків залежить від біта й фізичного порядку. Це не кодер one-way. Див. direction/NCDR233_ONE_EDGE_REPORT.md.
- **S4/S5:** додано обмежений лабораторний serializer та незалежний readback полів (фізичний слот, сторона, байти масок, необроблений операнд). Доведений механізм не встановлює відповідності всіх OSM no/only/via-way. Див. tools/ncdr233_file_profile.py і tools/ncdr233_s5_readback.py.
- **Довжина:** незмінений OEM з COREDLL перетворює поле запису маневру +4 з футів у метри: 1000→304, 5280→1609. У 0x03096638..44 0xC1 payload+0x0C отримує source+0xD4 плюс глобальний offset, потім 0x0307649C копіює його до запису. Альтернативний шлях використовує payload+0x1C. Зв’язок із **S5+10 не доведено**; не переносити одиниці або формулу. Див. OEM_MANOEUVRE_DISTANCE_TRACE.json і OEM_EDGE_METADATA_TRACE.json.
- **Реальні дороги:** збережений тег oneway=no на ділянці площі Героїв Майдану (27,68 м) та oneway=yes на ділянці Яворницького (52,08 м). Це геометричні метри WGS84 і теги напряму, не підтвердження актуального доступу. Для обох доступ автомобілів невідомий. Незалежний preflight блокує весь поточний граф: 268 дуг UNKNOWN_ACCESS, немає незалежно переглянутого ledger; три restriction records не можна мовчки відкинути. Див. evidence/ncdr233/source/.
- **Вибір пункту:** SH4 підтвердив два фрагменти передачі аргументів від дескрипторів маршруту через 0x0306D104/0x030718AC до контролера 0x03098AE8. Це не геокодування й не штатний вибір міста за назвою. Див. NCDR233_DESTINATION_ABI.json.

## Відтворення

З кореня проєкту. ROM/CD/EUZ — власні контрольні файли, не входять у пакет. Для OEM SH4 потрібне попереднє середовище Python з pypcode.

    export PYTHONPATH=.
    E=evidence/ncdr233
    BASE=evidence/ncdr231/linked/Dnipro-linked.NON_DRIVABLE_FIXTURE.mp0lab
    P="$E/lab/Dnipro-file-control.NON_DRIVABLE_FIXTURE.mp0lab"
    python3 -m ncdr_mac lab compile-file-control "$BASE" --output /tmp/new.NON_DRIVABLE_FIXTURE.mp0lab
    python3 tools/ncdr232_interparcel_route.py "$ROM" "$CD" "$P" 2 4096 > exact.json
    python3 tools/ncdr232_route_check.py "$P" exact.json
    python3 tools/ncdr232_interparcel_route.py "$ROM" "$CD" "$BASE" 2 4096 > rejects.json
    python3 tools/ncdr232_route_check.py "$BASE" rejects.json
    python3 tools/ncdr232_interparcel_route.py "$ROM" "$CD" "$E/lab/Dnipro-30-file-control.NON_DRIVABLE_FIXTURE.mp0lab" 98315 16384 --frontier-capacity 256 > exact30.json
    python3 tools/ncdr233_s5_readback.py "$P"
    python3 -m ncdr_mac lab semantic-preflight evidence/ncdr224/OSM_DRIVING_SUBGRAPH.json
    python3 tools/ncdr233_manoeuvre_distance.py "$ROM" "$CD"
    NCDR_REAL_MP0="$EUZ" NCDR_MP0="$EUZ" python3 -m unittest discover -s tests -v
    python3 -m unittest tools.ncdr233_semantic.test_semantic_preflight -v

Синтетичні маски відтворюються через tools/ncdr233_file_profile.py --mask-edge 0 0 0 2 та з --s4-permutation 0 2 0 3 2 1 і маскою 2/8. Команди всього набору endpoint selection в evidence/ncdr233/direction/NCDR233_ONE_EDGE_REPORT.md.

## Інтеграція й обмеження

57 регресій, 15 перевірок source gate, 62 перевірки endpoint logic пройшли; 0 невдалих і 0 пропущених у цих наборах. Окремо 10 успішних FILE_EXACT прогонів і одна штатна відмова. У попередньому архіві перевірено всі 199 контрольних сум.

База 2477d09 незмінна; локальна гілка ncdr233-file-exact. Віддалені main і PR #3 перевірено read-only; публікації немає. Lenovo / Manus не перезаписувалися й не були доступні для перевірки. Пакет містить інкрементальний Git bundle, SHA-256, MP0 й стиснені траси. Оригінальний MP0, ROM і WinCE не включено.

**Не доведено:** семантично коректний MP0, фізичну довжину S5, профіль класу/доступу, універсальні повороти, пошук пункту призначення, підказки, повний набір ресурсів, оптичний образ або фізичне приймання. Усі нові MP0 — NON_DRIVABLE. На поїздку не використовувати.

**Наступна критична дія:** на підтвердженій односторонній дорозі відокремити штатну перевірку допустимості руху від вибору фізичної сторони та порядку вихідних рядків. Паралельна залежність довжини: довести джерело native distance accumulator +0xD4.
