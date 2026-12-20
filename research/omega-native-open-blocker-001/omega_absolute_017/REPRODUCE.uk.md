# Відтворення OMEGA 017

Вхід `ee85fdb6b2f02438f717166de725df54c5fe9ee6`. Використовуйте власні законні оригінали; не публікуйте їхні байти, секції ROM або карти. Ці команди не створюють носій для встановлення.

## Незмінна регресія

Python 3.12, PyPcode 3.3.3, PyOsmium 4.2.0, freetype-py 2.5.1. Пінуйте окремі робочі копії [за OMEGA 016](../omega_absolute_016/REPRODUCE.uk.md), додаючи піновану копію REPO016. Приватні секції та еталони готуються за [GENESIS 001](../genesis_001/REPLAY.uk.md) і [OMEGA 006](../omega_absolute_006/ROM-REFERENCE.uk.md).

```sh
bash replay_immutable_017.sh REPO016 REPO015 REPO014 REPO013 REPO012 REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 \
  DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR
python -B public_manifest_017.py . --check
```

Суворий H26 перебудовується [пінованою командою](../omega_absolute_014/REPRODUCE.uk.md#суворий-h26). Самі тести й хеші не є доказом Windows CE, маршруту чи фізичного приймання.

У цій кампанії **1 129/1 129 × 2**, без пропусків; [SHA-256 журналів](regression/REGRESSION-1129.json). Для адресних тестів 016 передається точний REPO015 через `OMEGA016_BASE`, без редагування успадкованого тесту. [42/42 файлів суворої перебудови H26](regression/H26-UNTOUCHED-017.json) збіглися з еталоном. Це регресія, не штатне приймання.

## Спільний лабораторний конвеєр

Із опублікованого каталогу OMEGA 017 і окремої точної копії REPO016:

```sh
P=/path/to/omega_absolute_017
PYTHONHASHSEED=437 python -B "$P/integration/map_factory_017.py" run --repo "$REPO016" \
  --jobs 2 --output "$PRIVATE/A.NON_DRIVABLE" > "$PRIVATE/A.json"
PYTHONHASHSEED=997 python -B "$P/integration/map_factory_017.py" run --repo "$REPO016" \
  --jobs 2 --output "$PRIVATE/B.NON_DRIVABLE" > "$PRIVATE/B.json"
cmp "$PRIVATE/A.json" "$PRIVATE/B.json"
diff -qr "$PRIVATE/A.NON_DRIVABLE" "$PRIVATE/B.NON_DRIVABLE"
python -B "$P/integration/map_factory_017.py" compare --output "$PRIVATE/A.NON_DRIVABLE" \
  --other "$PRIVATE/B.NON_DRIVABLE"
```

Обидва каталоги мають бути новими. За обмежень пам'яті використовуйте `--jobs 1`. Звичайне значення `release-guard` — код 3, без носія на виході. Приватні ліцензовані входи потрібні лише для окремих, явно позначених штатних компонентних контролів.
