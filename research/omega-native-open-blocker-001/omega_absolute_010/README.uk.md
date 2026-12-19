# OMEGA ABSOLUTE 010

База: `8768613593da0e81b8aa71d5d656eb06712d28c3`. **BLOCKER 001 / NO_GO.** Регресійний прогін не є прийманням. Носій не створювався; фізичне випробування не проводилось.

## Повторити незмінну регресійну базу

Потрібні Python 3.12, PyPcode 3.3.3, PyOsmium 4.2.0 та окремі точні робочі копії п'яти ревізій. [OMEGA 009](../omega_absolute_009/README.uk.md) описує підготовку приватних еталонів без публікації оригінальних бінарних даних.

~~~sh
bash replay_immutable_010.sh REPO009 REPO008 REPO007 REPO006 REPO005 \
  DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR
python -B public_manifest_010.py . --check
~~~

[Квитанція та тестові журнали](regression/): двічі по 590, нуль пропусків. У `REGRESSION-590.log` кожен блок має ім'я й розмір оригінального журналу; SHA-256 блоку наведено в `REGRESSION-590.json`. Шість окремих журналів відтворення давніших кампаній та `OLDER-217.json` додаються окремо.
