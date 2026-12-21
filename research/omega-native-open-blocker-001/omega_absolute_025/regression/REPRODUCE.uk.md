# Відтворення підготовчої OMEGA 025

`BASE` — точний checkout `bc5c6e368c446a980572bd31c7e8dd1705e39399`.
Базу OMEGA 024 не підтверджено; цей код не заміняє її. `O25` — каталог
складеної підготовчої гілки. Потрібні Linux, Python 3.12 і залежності,
названі у звітах окремих компонентів. Для PBF використано PyOsmium;
для незалежного кадру Pillow та системний шрифт з перевіркою cmap.

```sh
export OMEGA_BASE="$BASE"
cli="$O25/master/master_cli.py"
python -B "$cli" --help
python -B "$cli" readiness
python -B "$cli" oem-status
python -B "$cli" release-guard  # очікуваний код 3
```

H26: перевірити SHA-256 пінованого ZIP та `DUAL-SOURCE.osm` за
[базовим походженням](../../omega_absolute_023/regression/SOURCE-PROVENANCE-023.json).
Не публікувати приватні ZIP, образи дисків, ROM, адресні таблиці чи SQLite.

```sh
P=research/omega-native-open-blocker-001
sha=$(sha256sum "$H26_XML" | cut -d' ' -f1)
python -B "$BASE/$P/omega_absolute_023/road/osm_index_023.py" "$H26_XML" \
  "$PRIVATE/h26.sqlite" "$sha" --format xml
pin=$(sha256sum "$PRIVATE/h26.sqlite" | cut -d' ' -f1)
python -B "$cli" compile --store "$PRIVATE/A.FACTORY.NON_DRIVABLE" \
  --index "$PRIVATE/h26.sqlite" --index-pin "$pin" --profile all
python -B "$cli" verify-generation "$PRIVATE/A.FACTORY.NON_DRIVABLE"
```

Для двох чистих прогонів повторити в окремому сховищі B та виконати
`compare`. Для пошуку використовувати `address-search --help`; адресний
результат не є автомобільним під'їздом. Штатна навігація цими командами
не запускається. Регресії 1 480, суворий H26 та історичні 12 профілів
відтворюються [командами 023](../../omega_absolute_023/regression/REPRODUCE.uk.md)
на точних історичних checkout і законних приватних входах.
