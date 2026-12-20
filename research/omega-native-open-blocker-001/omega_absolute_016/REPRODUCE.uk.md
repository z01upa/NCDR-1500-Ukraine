# Відтворення OMEGA 016

Точний вхід: `1d0c3bd4f7d58ca0e9b35afd0eaf8d378a296880`. Це лабораторний конвеєр, не процедура встановлення карти. Використовуйте власні законні оригінали в окремому приватному каталозі. Виходи не містять приймального ISO.

## Відновлення еталонів і незмінна регресія

1. Python 3.12, PyPcode 3.3.3, PyOsmium 4.2.0. Підготуйте приватні секції і контрольні байти за [GENESIS 001](../genesis_001/REPLAY.uk.md) та [OMEGA 006](../omega_absolute_006/ROM-REFERENCE.uk.md).
2. Пінуйте окремі робочі копії за [OMEGA 015](../omega_absolute_015/REPRODUCE.uk.md) і [таблицею OMEGA 014](../omega_absolute_014/REPRODUCE.uk.md). Додайте REPO015 з точним SHA вище.
3. Виконайте незмінні тести й перевірте публічний маніфест:

```sh
bash replay_immutable_016.sh REPO015 REPO014 REPO013 REPO012 REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 \
  DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR
python -B public_manifest_016.py . --check
```

Для суворого H26 залишається чинною [пінована команда попередньої збірки](../omega_absolute_014/REPRODUCE.uk.md#суворий-h26). Початковий MP0: `d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13`. Оригінальний BeNeLux: `0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd`. Ні сирий ROM, ні оригінальні дані карти не додаються до звіту. Публічні SHA-256 описують докази, а не підтверджують живе приймання.

У цій кампанії пройшло **1 033/1 033 × 2** без пропусків. [SHA-256 118 регресійних журналів](regression/REGRESSION-1033.json). Незалежна нова збірка H26 зійшлася з попереднім еталоном для [усіх 42 файлів](regression/H26-TWIN-COMPARE-016.json). Це перевірки збереження бази, не нові приймальні результати.

## Одна лабораторна команда для кампанії

Встановіть також `freetype-py==2.5.1` для незалежної перевірки шрифту. QEMU10, QEMU11, SH4CC і KERNEL підготуйте за [системною інструкцією](platform/PLATFORM-016.uk.md). Нижче обидва каталоги результату мають бути новими; назви не можна використовувати для встановлюваного носія.

```sh
P=/path/to/omega_absolute_016
args=(--repo "$REPO015" --repo-014 "$REPO014" --repo-011 "$REPO011"
      --repo-009 "$REPO009" --repo-008 "$REPO008" --h26-zip "$H26_ZIP"
      --mf002-zip "$MF002_ARCHIVE" --decoded "$DECODED_ROM" --modules "$MODULES"
      --benelux "$BENELUX_ISO" --toolchain-root "$QEMU10" --comparison-root "$QEMU11"
      --sh4cc-root "$SH4CC" --kernel "$KERNEL")

PYTHONHASHSEED=683 python -B "$P/integration/map_factory_016.py" run --profile campaign --jobs 2 "${args[@]}" \
  --output "$PRIVATE/A.NON_DRIVABLE" > "$PRIVATE/A.json"
PYTHONHASHSEED=997 python -B "$P/integration/map_factory_016.py" run --profile campaign --jobs 2 "${args[@]}" \
  --output "$PRIVATE/B.NON_DRIVABLE" > "$PRIVATE/B.json"
cmp "$PRIVATE/A.json" "$PRIVATE/B.json"
diff -qr "$PRIVATE/A.NON_DRIVABLE" "$PRIVATE/B.NON_DRIVABLE"
python -B "$P/integration/map_factory_016.py" compare --output "$PRIVATE/A.NON_DRIVABLE" \
  --other "$PRIVATE/B.NON_DRIVABLE"
```

За нестачі пам'яті використовуйте `--jobs 1`. Профіль `compat` об'єднує лише незалежні відкриті/хостові контроли. `release-guard` не створює ISO й повертає 3. Жоден запуск не є дозволом використовувати експериментальну карту в автомобілі.
