# Відновити пропущені джерельні члени, не розгортаючи глобальні відношення

Потрібні Python 3.11+, osmium-tool 1.18.0, для незалежного читача також pyosmium. Один приватний PBF України, SHA e08b4a8f88711aea8d8c9fa89b4eb161708c79a9290e30a6aee5cf748853a881, та один точний виріз O25 SHA 10637d1d2c66cf2f01afc09493dc42e4c4e44341fbaabc51d0d3045885291552. Команда O25 для вирізу: osmium extract -s smart -S types=restriction -p source-mask.geojson -o windows.osm.pbf ukraine-261219.osm.pbf; три прямокутники MultiPolygon наведено в O25 geometry/SOURCE-COMPLETENESS.json, маску будує national_windows.py. Заміна на latest відхиляється.

~~~sh
python source_closure_026.py ukraine-261219.osm.pbf windows.osm.pbf road.SOURCE_ONLY --admit road
python source_closure_026.py ukraine-261219.osm.pbf windows.osm.pbf restriction.SOURCE_ONLY --admit restriction
python verify_closure_026.py road.SOURCE_ONLY
python verify_closure_026.py restriction.SOURCE_ONLY
python -m unittest -v test_closure_026
~~~

Межа: за замовчуванням до 64 відношень type=route,route=road або type=restriction, до 128 прямих членів у кожному, не більше 100 000 різних геометричних вузлів. Відношення з членом-відношенням не розгортаються. З кандидатів пріоритет мають ті, що посилаються за межі вирізу, далі числовий ID. Відновлення охоплює самих прямих членів та впорядковані вузли кожного обраного шляху. Незамкнене відношення зберігає оригінальні посилання і **не** зараховується як замкнене. Геометрія навіть повністю відновленої лінії не є доказом доступу. Результат є приватним шаром із OSM-об’єктами, а не перепакуванням вихідного PBF. При зміні правил чи входу це інше покоління. Хеші вихідних файлів не є еталонами 1 095 утриманих правил. Жодної нової території між міськими вікнами як навігаційного коридору.

Окремий історичний H26: перевірити точний XML (a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741), osmium sort у власний h26-sorted.osm.pbf; osmium extract -s complete_ways -b 36.21,50.00,36.25,50.025 -o h26-cut-sorted.osm.pbf h26-sorted.osm.pbf. Викликати build із **обома точними** SHA у H26-BOUNDED-RESTRICTION.json і max_roots=32, admit='restriction'; повторити незалежний verify. Другий режим road відмовив через відсутність коренів у цьому історичному вікні, не через відсутність реальних доріг.

© OpenStreetMap contributors, ODbL 1.0: https://www.openstreetmap.org/copyright . Не публікувати власницькі ресурси чи водійські носії.

~~~sh
python check_window_scope_026.py windows.osm.pbf
python verify_origin_026.py ukraine-261219.osm.pbf windows.osm.pbf road.SOURCE_ONLY restriction.SOURCE_ONLY
~~~

Друга команда окремо відкриває обидва оригінальні PBF через pyosmium. Вона порівнює не тільки SHA виходу, а й набір типізованих ID, версію, час, доступні метадані, всі теги, координати та впорядковані члени/ролі. Точна різниця «країна мінус виріз» перевіряється тільки для потрібних об'єктів. 547 відновлених шляхів та їхні 6 904 відсутні у вирізі вузли **не можна** віднімати одним числом від 49 040 історичних входжень: різні одиниці (унікальні об'єкти та входження), і вузли є також залежностями другого рівня. Аналітичний обсяг усього O25-вирізу (2 619 декларацій обмежень) відрізняється від обсягу скомпільованого геометричного профілю (2 394).
