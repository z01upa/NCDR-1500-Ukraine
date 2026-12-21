# Відтворення OMEGA 029

Лише приватний хостовий LAB. Потрібні Python 3.12, SQLite, Pillow,
GEOS, osmium-tool 1.18.0 та PyOsmium 4.2.0. `BASE` вказує на
checkout з OMEGA 028, `C` на каталог OMEGA 029, `W` на новий
приватний каталог. Усі команди записують **тільки** приватні
NON_DRIVABLE виходи; жодна не запускає OEM або не записує носій.

```sh
P="$BASE/research/omega-native-open-blocker-001"
export OMEGA_BASE="$BASE" OMEGA026_BASE="$BASE" PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$P/omega_absolute_023/road${PYTHONPATH:+:$PYTHONPATH}"
sha256sum "$COUNTRY_PBF" "$H26_ZIP"
# Потрібні e08b4a8f…a881 та a5ffd7ad…edf36 відповідно.
mkdir -p "$W"
python3 -B "$P/omega_absolute_025/geometry/national_windows.py" \
  "$COUNTRY_PBF" "$W/windows" --osmium "$(command -v osmium)"
for name in pisochyn kharkiv dnipro kryvyi-rih multiregion-windows; do
  for layout in xy xy-reverse; do
    python3 -B "$P/omega_absolute_025/geometry/neutral_geometry_025.py" \
      build "$W/windows/windows.sqlite" "$W/$name-$layout.sqlite" \
      --profile "$name" --layout "$layout"
  done
done
```

Регіональна геометрія `xy` відповідає редакції з пінованого
OMEGA 025-028, якщо точний відбиток також збігся. `xy-reverse`
переупорядковує фізичні табличні ключі, а не геометрію.
Нові польові компілятори можна застосувати двома розкладками до
одного й того самого кваліфікованого `xy` входу. Інструкції для
одержання входів і відтворення двох попередніх H26-пакетів:
[OMEGA 028](../omega_absolute_028/master/REPRODUCE.uk.md).

```sh
python3 -B "$C/verification/clean_replay_029.py" "$H26_PASS_1" "$H26_PASS_2"
python3 -B "$C/provider/verify_cross_029.py" "$BASE" "$H26_PASS_1" "$W/provider"
python3 -B "$C/mp0/dated_mp0_029.py" build "$BASE" "$W/kharkiv-xy.sqlite" \
  a "$W/kharkiv-a.NON_DRIVABLE.sqlite"
python3 -B "$C/mp0/dated_mp0_029.py" verify "$BASE" "$W/kharkiv-xy.sqlite" \
  "$W/kharkiv-a.NON_DRIVABLE.sqlite"
python3 -B "$C/master/factory_029.py" release-guard
# Очікується код 3, а не дозвіл випуску.
```

Для повного наскрізного прогону та команд порівняння див.
[інтеграційне відтворення](master/REPRODUCE.uk.md) і
[відтворення пошукових доменів](resource/REPRODUCE-RESOURCES.uk.md).

Фіксація SHA-256 потрібна для повторення саме цих дослідів, а не
як доказ OEM-сумісності. Новий публічний PBF з іншим хешем є іншим
вхідним поколінням. Не публікувати приватні джерела, індекси та
бінарні пакети.
