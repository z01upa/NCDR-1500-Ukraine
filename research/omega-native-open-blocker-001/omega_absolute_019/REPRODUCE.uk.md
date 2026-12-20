# Відтворення OMEGA 019

База `d5d0c757b608987c272a46f439a170fe76117e85`. Випуск **BLOCKER 001 / NO_GO**.
Команди відтворюють лабораторні артефакти та доказові квитанції; вони не створюють
приймального ISO і не змінюють навігатор. Не використовуйте вихід для водіння.

## Історична регресія

Потрібні Python 3.12, PyPcode 3.3.3, PyOsmium 4.2.0, freetype-py 2.5.1,
окремі піновані checkout за [інструкцією OMEGA 018](../omega_absolute_018/REPRODUCE.uk.md)
та свої законні приватні входи. Підготуйте точні еталони за
[GENESIS 001](../genesis_001/REPLAY.uk.md) й [OMEGA 006](../omega_absolute_006/ROM-REFERENCE.uk.md).
Не публікуйте відновлені секції ROM, оригінальні файли карт чи приватні профілі.

```sh
bash replay_immutable_019.sh REPO018 REPO017 REPO016 REPO015 REPO014 REPO013 REPO012   REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 DECODED_ROM ROM_REFERENCE   BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR
python -B public_manifest_019.py . --check
```

Перевірка в новому циклі не редагує успадковані тести: передає точні
`OMEGA018_BASE`, `OMEGA018_BASE17`, `OMEGA018_BASE16` та попередні змінні
відповідними обгортками. [Суворий H26](regression/H26-UNCHANGED-019.json)
повторюється командами [OMEGA 014](../omega_absolute_014/REPRODUCE.uk.md#суворий-h26);
його виходи не змішуються з новими редакціями.

[Окрему пропозицію LabBuild](https://github.com/z01upa/NCDR-1500-Ukraine/pull/3#issuecomment-7890115446)
можна відтворити у власному каталозі. Перед запуском звірте SHA-256 двох
вихідних блоків із [квитанцією](regression/LABBUILD-019.json). Запустіть
`PYTHONHASHSEED=317 python -B -Werror -m unittest discover -v` та повторіть
із 743. До 1 367 історичних перевірок ці 12 тестів не входять.

## Незалежна проба масштабу

```sh
PYTHONHASHSEED=547 python -B regression/road_scale_019.py REPO018 REPO017 REPO016 > scale-547.json
PYTHONHASHSEED=833 python -B regression/road_scale_019.py REPO018 REPO017 REPO016 > scale-833.json
cmp scale-547.json scale-833.json
cmp scale-547.json regression/ROOT-ROAD-SCALE-019.json
```

Дві топології, 5 та 12 парселів, незалежне читання обох фізичних розкладок.
Окрема позначка `held_at_bounded_capacity` означає штатну відмову **старого
лабораторного** маршрутизатора 018 на межі його охоплення, не помилку MP0
і не результат штатної навігації. Перевірка не розширює його межі навмання.

## MAP FACTORY v1.0 LAB

```sh
python -B integration/map_factory_019.py --version
python -B integration/map_factory_019.py --base18 REPO018 --base17 REPO017 --base16 REPO016 \
  seed --template terrace --parcels 3 --inputs NEW_INPUTS
python -B integration/map_factory_019.py --base18 REPO018 --base17 REPO017 --base16 REPO016 \
  build --inputs NEW_INPUTS --store NEW.NON_DRIVABLE
python -B integration/map_factory_019.py --base18 REPO018 --base17 REPO017 --base16 REPO016 \
  verify --store NEW.NON_DRIVABLE
bash regression/replay_factory_cli_019.sh REPO018 REPO017 REPO016 NEW_PRIVATE_RUN_DIRECTORY
```

Остання команда збирає чотири профілі в незалежних сховищах, порівнює
побайтово покоління, запускає два одночасні процеси та перевіряє відмови.
Вона випробовує резерв диска, зміни підписів, свідомий CLI-бар'єр Switchback
і очищення лише власного неактивного покоління з тестового сховища.
`--apply` на власному робочому сховищі видаляє вибрані лабораторні артефакти
лише після окремого рішення, не застосовуйте до єдиної копії потрібних даних.

[Платформений стенд](platform/PLATFORM-019.uk.md) ·
[Маршрутні та графічні контролі](navigation/NAVIGATION-019.uk.md)
· [Дорожній API та джерельний зріз H26](road/ROAD-019.uk.md) ·
[Транзакційна архітектура 1.0-LAB](integration/MAP-FACTORY-019.uk.md)

```sh
bash regression/replay_new_units_019.sh REPO018 REPO017 REPO016 NEW_LOG_DIRECTORY
```

[Нові журнали](regression/NEW-TESTS-019.json) та
[історичні 1 367](regression/REGRESSION-1367.json) обліковано окремо.
[Клієнт та SH COFF](provider/PROVIDER-019.uk.md).
