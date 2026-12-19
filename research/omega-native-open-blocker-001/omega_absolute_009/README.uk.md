# OMEGA ABSOLUTE 009 · інтеграція карти та штатних компонентів

База `bb77e78e59eed93179345b1d4cd2a11f5c69a387`. **BLOCKER 001 / NO_GO.** Штатне наскрізне читання, кадр і маршрут не підтверджені. Ця окрема гілка не змінює штатних перевірок, `main` або регресійних еталонів.

[Два прогони 523/523 без пропусків](regression/), зокрема 76 тестів OMEGA 008 і 447 попередніх. Це відтворення бази, не новий функціональний доказ. Потрібні Python 3.12, PyOsmium 4.2.0, PyPcode 3.3.3 і чотири окремі точні Git-ревізії. Для ROM та BeNeLux використати створені окремо офлайн-еталони з [інструкції OMEGA 006](../omega_absolute_006/ROM-REFERENCE.uk.md) й спосіб підготовки у [відтворенні OMEGA 008](../omega_absolute_008/README.uk.md). Запуск із цього каталогу:

```sh
bash replay_immutable_009.sh CHECKOUT008 CHECKOUT007 CHECKOUT006 CHECKOUT005 \
  DECODED_ROM PRIVATE_ROM_REFERENCE PRIVATE_BNL_REFERENCE EXACT_MF002_ARCHIVE NEW_LOG_DIRECTORY
python -B public_manifest_009.py . --check
```

Не містить ROM, карт, вихідних дорожніх витягів або ISO. Фізична перевірка не проводилась.

## Шляхи відтворення нової роботи

- [Єдиний лабораторний запуск, дві несумісні гілки та передача пари до Atlas](release-engineering/FULL-CHAIN-009.uk.md).
- [Точні OSM-теги, обмеження та реєстр фізичних ключів конкретної збірки](road-semantics/OSM-SEMANTICS-009.uk.md).
- [Вісім пов'язаних ресурсів H26](resource-chain/RESOURCE-CHAIN-009.uk.md), [контроль обмежень з адресними зв'язками](resource-turns/TURN-CROSSCHECK-009.uk.md).
- [Файловий контекст і межі ядра](system-storage/STORAGE-009.uk.md), [PDX, адресні компоненти та зв'язок із фізичним графом](navigation/NAVIGATION-009.uk.md).
- [Повний звіт про інтеграцію](RESULTS.uk.md) і [практичний протокол оригінального диска](release-engineering/PHYSICAL-009.uk.md).
- [Штатні графічні компоненти та PNG-прогони](atlas/ATLAS-009.uk.md), [67 нових тестів](TEST-SUMMARY-009.json).
