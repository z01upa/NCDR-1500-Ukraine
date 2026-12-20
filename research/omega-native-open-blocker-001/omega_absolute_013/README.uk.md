# OMEGA ABSOLUTE 013

База `ba7a065e29b121d5e3042fecd96a658ebe558119`. **BLOCKER 001 / NO_GO.** Компонентний лабораторний доказ не є штатним чи фізичним прийманням. ISO не створено.

## Регресія

Потрібні Python 3.12, PyPcode 3.3.3, PyOsmium 4.2.0 і окремі точні checkout 012–005. Приватні ROM та BeNeLux еталони готуються за [OMEGA 010](../omega_absolute_010/README.uk.md). Із цього каталогу:

~~~sh
bash replay_immutable_013.sh REPO012 REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 \
  DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR
python -B public_manifest_013.py . --check
~~~

[Журнали OMEGA 012](regression/OMEGA012-REGRESSION-013.log) та [хеші всього прогону](regression/REGRESSION-781.json). Двічі 781/781, без пропусків. Це відтворення еталонів, а не новий функціональний результат.
