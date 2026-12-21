# Повтор базових перевірок

`BASE` — точна чиста OMEGA 025:
`733822af890e0636ee65020ea46c6a6c63a920cf`.
Спочатку звірити SHA-256 у `omega_absolute_025/SHA256-MANIFEST.txt`.
Архівна 024 не є обов'язковою передумовою OMEGA 026.

Історичний повтор 1 480 тестів — незмінений рецепт 021 на окремих
точних checkout і власних законних приватних джерелах; лог
нормалізовано `collect_regression_022.py`. Для суворого H26 повторити
точну збірку OMEGA 009 seed 439/827 і порівняти 42 виходи.
Для 12 старих профілів використовувати `replay_profiles_023.py` і
`PROFILES-022.json`; перевіряти всі 838 продуктів за прохід.
Див. [команди OMEGA 025](../../omega_absolute_025/regression/REPRODUCE.uk.md)
та [піновані джерела OMEGA 023](../../omega_absolute_023/regression/SOURCE-PROVENANCE-023.json).

Readback O25: `master_cli.py compare` застосувати до кожної з п'яти
пар пінованих регіональних сховищ; `verify-generation --deep` до
пінованого H26. Ці повтори окремі від нових компонентів.
Оригінальні дискові образи, ROM, SDK, адресні бази й будь-які
невипускні контейнерні байти залишаються в приватних каталогах.

## Новий фізичний лабораторний ланцюжок

```sh
export OMEGA_BASE="$BASE"
export OMEGA026_BASE="$BASE"
export NCDR_PROVIDER_BASE="$BASE/research/omega-native-open-blocker-001/omega_absolute_025/provider"
Q="$O26/master/format_factory_026.py"
python -B "$Q" compile "$PINNED_KHARKIV_SQLITE" "$PRIVATE/A.NON_DRIVABLE" --way 89503763
PIN=$(sha256sum "$PRIVATE/A.NON_DRIVABLE/OFFLINE-EDITION.json" | cut -d' ' -f1)
python -B "$Q" open "$PINNED_KHARKIV_SQLITE" "$PRIVATE/A.NON_DRIVABLE" --edition-sha256 "$PIN"
python -B "$Q" release-guard    # очікуваний код 3
```

Геометрія має бути саме незалежно відтвореним SQLite профілю O25 —
не лише підміненою таблицею зі схожими координатами. Після першої
збірки зафіксуйте її SHA окремо; не отримуйте очікуваний SHA з
невідомого зміненого покоління в момент приймання. Файли в
`*.NON_DRIVABLE` не є приборами для встановлення.

Окремий дозволений офлайн-контроль BeNeLux:

```sh
python -B "$O26/provider/catalog_provider.py" list --benelux-image "$ORIGINAL_CD7184" --path DB
python -B "$O26/provider/catalog_provider.py" windows --benelux-image "$ORIGINAL_CD7184" --key BNLZ.MP0 --span 0:32 --span 128:256
```

Оригінальний образ не змінюється, не монтується штатною CDFS і не
створюється як вихід. Повтор стику штатних компонентів потребує
законного OEM-стенда, якого тут не було.
