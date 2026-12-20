# Switchback · MAP FACTORY 1.1.0-LAB

Компілятор зберігає попередній формат карти і словник назв. Для
Switchback графічна сітка може вибрати іншу фазу, якщо початкова
кладе справжній кінцевий якір дороги на межу напіввідкритої клітини.
Перевіряються зв'язки всіх написів із фактичними фрагментами FEA;
геометрію MP0 або адреси задля цього не пересувають. Це діагностичний
профіль, не Atlas і не карта для водіння.

```sh
m() {
  python3 -B map_factory_020.py --base19 "$BASE19" --base18 "$BASE18" \
    --base17 "$BASE17" --base16 "$BASE16" "$@"
}
m --version
m seed --template switchback --parcels 3 --inputs NEW_INPUT
PYTHONHASHSEED=411 m build --inputs NEW_INPUT --store a.NON_DRIVABLE
PYTHONHASHSEED=977 m build --inputs NEW_INPUT --store b.NON_DRIVABLE
m compare --store a.NON_DRIVABLE --other b.NON_DRIVABLE --strict-twins
m verify --store a.NON_DRIVABLE
m release-guard   # код 3, образ носія не створено
```

Потрібні окремі піновані checkout OMEGA 019, 018, 017, 016
(точні коміти перевіряються у CLI). [Незалежний повтор Switchback-3](ROOT-SWITCHBACK-TWINS.json)
перевірив рівність 68 файлів покоління.

За тією ж методикою [2 парселі](ROOT-SWITCHBACK-2-TWINS.json) дали 66
однакових файлів, [4 парселі](ROOT-SWITCHBACK-4-TWINS.json) — 70.

[Повний звіт і команди](MAP-FACTORY-020.uk.md) · [Квитанція повного повтору](SWITCHBACK-020.json).
Окремі регресії Classic, Bridges і Terrace‑2/3/4 зберегли всі попередні вихідні
файли етапів, крім підсумкового JSON із новою версією компілятора.
