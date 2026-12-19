# OMEGA ABSOLUTE 008 · три незалежні шляхи приймання

База: `547ae45cc486e1aa4175e2dacd371287b5d22064`. **BLOCKER 001 / NO_GO.** Окрема лабораторна гілка; цей контрольний коміт фіксує відтворення замороженої бази, не закриває приймальних випробувань. Немає ROM, карт, сирих географічних джерел, ISO, або матеріалів оновлення.

## Контрольний прогін

По 447 тестів у двох чистих циклах: 105 OMEGA 007, 125 OMEGA 006, 217 ранніх. Пропусків немає. [Журнали та квитанції](regression/). SHA-256 використовується тільки для звірки відтворюваності. Результат регресії окремий від нового функціонального доказу.

Використати три окремі робочі копії точних комітів, відновити адресований ROM із законно доступної незміненої копії за [GENESIS 001](../genesis_001/REPLAY.uk.md). Згенерувати незалежні хостові еталони за [інструкцією OMEGA 006](../omega_absolute_006/ROM-REFERENCE.uk.md) та `benelux_reference.py --repo CHECKOUT006 --iso PINNED_BENELUX --output PRIVATE_BNL_REFERENCE`. Для Python 3.12 встановити `osmium==4.2.0` і `pypcode==3.3.3` у локальне середовище, потім запустити:

```sh
bash replay_pinned_regressions_008.sh CHECKOUT007 CHECKOUT006 CHECKOUT005 \
  DECODED_ROM PRIVATE_ROM_REFERENCE PRIVATE_BNL_REFERENCE EXACT_MF002_ARCHIVE NEW_LOG_DIRECTORY
python -B public_manifest_008.py . --check
```

Фізичне приймання не проводилось. Штатний запуск системи цим прогоном не підтверджено.
