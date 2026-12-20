# Відтворення OMEGA 015

Використовуйте окремі чисті копії проєкту і власні законні вхідні дані. Сирих ROM, оригінальних або авторських карт, ISO та приватних матеріалів тут немає.

## Регресія

Python 3.12, PyPcode 3.3.3 і PyOsmium 4.2.0. Спосіб підготувати приватні еталони зафіксовано в [інструкції OMEGA 014](../omega_absolute_014/REPRODUCE.uk.md), де також наведено точні SHA попередніх дев’яти робочих копій. Додаткова копія REPO014 пінується на `7ca5eeff19c899cbe3550819282d80dbee7473d6`.

~~~sh
bash replay_immutable_015.sh REPO014 REPO013 REPO012 REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 \
  DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR
python -B public_manifest_015.py . --check
~~~

Двічі пройшли всі **957 успадкованих перевірок**, без пропусків. [Журнал повтору OMEGA 014](regression/OMEGA014-REGRESSION-015.log), [SHA-256 усіх журналів](regression/REGRESSION-957.json). Цей контроль зберігає базу і не є новою штатною функцією.
