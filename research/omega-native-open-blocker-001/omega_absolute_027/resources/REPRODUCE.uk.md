# Вулиця → перевірена фізична геометрія, OMEGA 027

**Лабораторні фрагменти, не карта для пристрою. BLOCKER 001 / NO_GO.** Два різні словники; кількості не додаються.

* `civic_s7_027.py` розширює готовий пошук O26: 7 504 історичні ключі / 11 251 твердження в двох адміністративних доменах. Слова і номери не переписуються. Відповідь на номер виділяє **вулицю**, а не місце зупинки. Збірка декодує історичний MP0; для всіх зазначених копій перевіряє типи кінців, координати й одного власника RD. Далі вимагає той самий іменований шлях із **кожним** упорядкованим вихідним сегментом, ID та E7, а в новому виході звіряє слоти й метричне поле S5. Запис S7: сім байтів, `<HBI` (локальний S5, нульовий режим, історичний авторський RD). Пропуски не заповнюються. Немає копіювання дозволів, S8 чи каузального висновку про OEM.
* `street_domains_027.py` читає історичні **CTY, CT, CL, RT, RL і RD**, незалежно перевіряє локальні пошукові домени, заново компілює чотири тіла пошуку і S7 для тих доріг, які мають підтверджений фізичний сегмент у конкретному регіональному вікні. Знайдену вулицю не відкидає через відсутність номерів будинків. Фізичні літери походять з точного авторського RD, а не з автоматичної транслітерації. UTF-8 джерельні написи (`name`, `name:uk`, `name:en`, `name:uk-Latn`) зберігаються окремо з буквальним тегом і ID шляху. Це не нова таблиця гліфів.
* Слот RD стосується **історичної географічної належності**. Сучасна межа громади або наявність нині будинку не доведена цим переходом. Дніпро/Кривий Ріг мають фізичну геометрію, але для цього конвеєра немає прив'язаного H26 RD; це **не відсутність вулиць**. Об'єднання чотирьох вікон не є коридором між містами.

## Відтворення

Змінні: `BASE` — checkout з точним 026; `SRC` — ця тека; `P` — нова приватна робоча тека; `ZIP` — точний H26 archive; `OLD` — точний O25 H26 sqlite; `GEO` — O25 SQLite потрібного профілю; `MA/MB` — відповідні фізичні A/B agent 3; `CELLS` — відповідні type-20 клітини навігаційного напряму. У публічному дереві лише код і агреговані квитанції, без сирих записів, SDK чи OEM-носіїв.

```sh
set -eu
pin(){ sha256sum "$1" | cut -d' ' -f1; }
export OMEGA026_BASE="$BASE"
C="$BASE/research/omega-native-open-blocker-001/omega_absolute_026/completion/resources/civic_wire_026.py"
for layout in A B; do
  CV="$P/civic-$layout"; W="$P/new-$layout.NON_DRIVABLE"; T="$P/streets-$layout.NON_DRIVABLE"
  if [ "$layout" = A ]; then M="$MA"; else M="$MB"; fi
  python3 -B "$C" "$BASE" build "$ZIP" "$CV" "$layout"    # O26 exact, reuse if already built
  MP=$(pin "$M/BUILD.json"); CP=$(pin "$CV/MANIFEST.json")
  python3 -B "$SRC/civic_s7_027.py" "$BASE" build --archive "$ZIP" --historical "$OLD" --geometry "$GEO" --civic "$CV" --civic-pin "$CP" --mp0 "$M" --mp0-pin "$MP" --out "$W"
  python3 -B "$SRC/street_domains_027.py" "$BASE" build --archive "$ZIP" --historical "$OLD" --geometry "$GEO" --civic "$CV" --civic-pin "$CP" --mp0 "$M" --mp0-pin "$MP" --out "$T"
  python3 -B "$SRC/street_domains_027.py" "$BASE" check --civic "$CV" --mp0 "$M" --mp0-pin "$MP" --out "$T" --street-pin "$(pin "$T/STREET-EDITION.json")"
  python3 -B "$SRC/whole_street_graphics_027.py" "$BASE" "$CV" "$M" "$MP" "$T" "$(pin "$T/STREET-EDITION.json")" "$CELLS" "$(pin "$CELLS/manifest.json")"
done
python3 -B "$SRC/qualify_s7_027.py" "$BASE" "$P/civic-A" "$MA" "$P/new-A.NON_DRIVABLE" "$P/civic-B" "$MB" "$P/new-B.NON_DRIVABLE" --cells "$CELLS"
python3 -B "$SRC/street_domains_027.py" "$BASE" lookup --civic "$P/civic-A" --mp0 "$MA" --mp0-pin "$(pin "$MA/BUILD.json")" --out "$P/streets-A.NON_DRIVABLE" --street-pin "$(pin "$P/streets-A.NON_DRIVABLE/STREET-EDITION.json")" --city Харків --street '1-а Поперечна вулиця'
```

Для регіону без підтверджених RD крок `street_domains build` умисно відмовляє, чотири фіктивні пошукові ресурси не створюються. Слабший civic-шлях записує порожній S7-потік як негативний результат. Для перевірки справжніх доказів звірте одержані хеші з пінованими у JSON цього каталогу, а не просто вірте локальному самопідписаному маніфесту. Кадри переглядача та межу живого Atlas див. у сусідньому напрямі navigation.
