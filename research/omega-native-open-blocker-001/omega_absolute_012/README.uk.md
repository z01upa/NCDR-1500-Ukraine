# OMEGA ABSOLUTE 012

База `f3811485a3f76977114d70ed045037f89980812b`. **BLOCKER 001 / NO_GO.** Лабораторні компоненти не є фізичним або штатним прийманням. Без ISO і без змін попередніх еталонів.

## Регресія

Python 3.12, PyPcode 3.3.3, PyOsmium 4.2.0. Потрібні окремі точні checkout 011–005. Приватні ROM/BeNeLux еталони готуються за [OMEGA 010](../omega_absolute_010/README.uk.md). З каталогу 012:

~~~sh
bash replay_immutable_012.sh REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 \
  DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR
python -B public_manifest_012.py . --check
~~~

[Хеші журналів](regression/REGRESSION-711.json): 711/711 у двох прогонах, без пропусків. Це відтворення еталону, а не новий функціональний результат.

## Результати

- [Зведення, 12 ресурсів і межі приймання](RESULTS.uk.md).
- [SH‑4 на двох версіях QEMU](sh4/SH4-MACW-012.uk.md).
- [Типізовані кінці та карта допустимих для читача записів](road/ROAD-012.uk.md).
- [Серіалізація S8](resources/S8-LAYOUT-012.uk.md) та [негативи відбору IL](resources/IL-HEAD-SUPPORT-012.uk.md).
- [Штатна черга оригіналу](navigation/NAVIGATION-012.uk.md) та [зв'язок з оригінальним адресним вибором](navigation/ADDRESS-FRONTIER-012.uk.md).
- [Окремий шар FEA 1:200 000](atlas/H26-COARSE-FEA-012.uk.md).
- [Одна команда MAP FACTORY](integration/INTEGRATION-012.uk.md).
- [Протокол стаціонарної перевірки](integration/PHYSICAL-012.uk.md) і [форма результату для власника](integration/OWNER-RESULT-012.uk.md).
