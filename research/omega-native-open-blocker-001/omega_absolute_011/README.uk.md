# OMEGA ABSOLUTE 011

База: `8f8da17b0b6a5df0e9b2c189e4860fc991714601`. **BLOCKER 001 / NO_GO.** Компонентний доказ не є фізичним чи наскрізним штатним прийманням. ISO не створено.

## Повторити незмінні 650 тестів

Потрібні Python 3.12, PyPcode 3.3.3, PyOsmium 4.2.0 і точні checkout 010–005. Приватні ROM/BeNeLux еталони готуються за [OMEGA 010](../omega_absolute_010/README.uk.md). Режим лише для читання.

~~~sh
bash replay_immutable_011.sh REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 \
  DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR
python -B public_manifest_011.py . --check
~~~

[Хеші журналів](regression/REGRESSION-650.json) і [два журнали 60 тестів OMEGA 010](regression/OMEGA010-SEMANTIC-REGRESSION.log). У кожному наборі пройшло 650 із 650, без пропусків. Це відтворення еталону, не новий функціональний доказ.

## Незалежні компоненти

- [Стани ресурсів і доказові межі](RESULTS.uk.md).
- [Standalone SH‑4](sh4/SH4-CONFORMANCE-011.uk.md).
- [Оптичний контроль BeNeLux](atlas/OPTICAL-MEDIA-011.uk.md).
- [Два окремі профілі MP0 та перевірки оригіналів](road/ROAD-011.uk.md).
- [Типізовані кінці й частковий штатний запис наступного ребра](navigation/NAVIGATION-011.uk.md).
- [Приватний адресний індекс і негативи PDX/IL](resources/AUTHOR-ADDRESS-011.uk.md).
- [Штатні графічні компоненти FEA на чотирьох рівнях](atlas/ATLAS-FEA-011.uk.md).
- [Єдина команда MAP FACTORY 011 і два чисті повтори](integration/INTEGRATION-011.uk.md).
- [Протокол стаціонарного приймання на оригінальному диску](integration/PHYSICAL-011.uk.md), не виконаний.
- [Окремі повтори координатора](INDEPENDENT-REPLAYS-011.json) · [маніфест SHA-256](SHA256-MANIFEST.json).
