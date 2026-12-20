# Незалежне відтворення OMEGA 022

`R21` — недоторканий checkout `0d7d9257dcc30aa00804a17d05b9c884ec55e854`;
`O22` — каталог цього звіту; `P=research/omega-native-open-blocker-001`.
`HIST/r05`…`r20` — точні історичні копії, див.
[OMEGA 021](../../omega_absolute_021/regression/REPRODUCE.uk.md) і
[таблицю 014](../../omega_absolute_014/REPRODUCE.uk.md).
Старі перевірки використовують `git show` попередніх ревізій: забезпечте їм
доступ до об'єктів цих комітів, не використовуйте ізольовані shallow-копії
без потрібних об'єктів і передавайте фізичні шляхи (H26 відхиляє symlink).
Вихідні робочі каталоги мають бути новими й приватними. Матеріали OEM,
оригінальні файли дисків і приватні карти не включені в цей коміт.

## Повтори без оригінальної карти чи ROM

```sh
python -B "$O22/road/replay_history_cache_022.py" "$R21"
python -B "$O22/navigation/replay_choice_022.py" "$R21" "$HIST" \
  | cmp - "$O22/navigation/ROUTE-CHOICE-022.json"

python -B "$O22/integration/replay_profiles_022.py" --base21 "$R21" \
  --hist "$HIST" --out "$NEW_PROFILES"
python -B "$O22/integration/map_factory_022.py" --base21 "$R21" profiles
python -B "$O22/integration/map_factory_022.py" --base21 "$R21" release-guard
# Останній код 3 — очікувана відмова.
```

Офлайн-історія повторює три канонічні зрізи, які незалежно звірено з
історією OSM; вона не надсилає запитів і не претендує на свіжий зріз.
Приклад прямого запуску source-build та інструкція з відмов файлів —
[опис інтеграції](../integration/MAP-FACTORY-v1.3-LAB.uk.md).

## Точні приватні еталони й платформа

1. Для 1 480 тестів підготуйте приватні законні еталони та залежності
   за OMEGA 021. Запустіть незмінений `replay-1480-021.sh` з усіма
   пінованими копіями; нормалізуйте лише час тестів:
   ```sh
   python -B "$O22/regression/collect_regression_022.py" "$LOGS" \
     "$R21/$P/omega_absolute_021/regression/REGRESSION-1480.json"
   ```
2. Дві збірки суворого H26: команда з OMEGA 014, `PYTHONHASHSEED=439/827`.
   Звірте [42 SHA-256](H26-022.json). Потокові аудити:
   ```sh
   python -B "$O22/road/h26_policy_022.py" "$R21" "$H26_ZIP" \
     | cmp - "$O22/road/H26-POLICY-022.json"
   python -B "$O22/resources/h26_address_022.py" "$H26_ZIP" \
     | cmp - "$O22/resources/H26-ADDRESS-022.json"
   python -B "$O22/resources/zone_recheck_022.py" "$R21" "$HIST/r20" "$BNL_ISO" \
     | cmp - "$O22/resources/ZONE-RECHECK-022.json"
   ```
3. Збірки QEMU: опубліковані OMEGA 020 `platform/build-tmu-ab.sh`
   та OMEGA 021 `platform/build-021.sh`. Розміщуйте `TMPDIR` на томі
   з достатнім місцем. Контроли QMP без гостя, TMU та PTEA описані
   в [платформеному звіті](../platform/BOARD-022.uk.md).
4. [Незалежний адресний контроль](../resources/ADDRESS-RESOURCES-022.uk.md)
   використовує синтетичні позитиви й негативи біля справжніх форматів,
   не реальну навігаційну адресу. [Контроль SDK](../provider/SDK-022.uk.md)
   не виконує опубліковані історичні зразки PE і не створює OEM-запуск.

На перевіреному обладнанні/віртуальному середовищі приймальний носій
не створювався. Згода файлових хешів є перевіркою артефактів, а не
доведенням поведінки на фізичному NCDR.
