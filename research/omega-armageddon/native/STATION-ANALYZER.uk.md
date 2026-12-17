# Аналіз майбутнього стаціонарного запису

Це інструмент для [протоколу Delft та Aalbeke](ADDRESS-BREAKTHROUGH.uk.md),
а не інструкція запису CD або зміни пристрою. Подавайте локальну
транскрипцію і хеші окремих записів. Не публікуйте відео чи інші приватні
дані як частину GitHub-дельти.

```sh
python3 -I -S -B research/omega-armageddon/native/station.py PRIVATE-RECORD.json
```

На верхньому рівні потрібні `image_sha256`, `mp0_sha256`,
`environment: "NCDR1500"`, `unmodified: true`, `stationary: true`,
`firmware_update: false`, `stock_close_observed` і масив `sessions`
з двома записами `phase: "open"` і `phase: "reopen"`. Кожен має
окремий `recording_sha256` і `stock_open_observed`.

- `intersections`: окремо `OUDE DELFT → BAGIJNHOF` та
  `BAGIJNHOF → OUDE DELFT`. Для кожного напряму передайте ознаки
  `clear_filter`, `failure`, `first_visible`, `last_visible`;
  за наявності `reported_total` або `empty_message_visible`.
  `pages` містить `start`, `frame_sha256`, `rows`, для кожної
  наступної сторінки потрібне спільне видиме значення з попередньою.
- `houses`: окремі ключі `DELFT/BAGIJNHOF/84` і
  `AALBEKE/DOOMANSTRAAT/6` з рядками `requested` і `selected`
  (або `null`) та `result`: `accepted`, `rejected`,
  `field_unavailable` або `street_only`.

Неповний або суперечливий список не стає доведеною відсутністю.
Підставлений приладом номер не стає точним збігом. За відсутності
реального закриття повторна сесія не вважається доведеною.
Опційний Python API приймає незалежно зафіксовані повні ламані й
калібровану похибку для Aalbeke; метрика повинна мати ті самі хеші
записів, а точний запит закріплено в аналізаторі. Він не підміняє
штатний журнал або експертну перевірку кадрів.

Код 3 означає: формат проаналізовано, **NO_GO** зберігається.
Код 2 означає, що вхідні дані відхилено.

Для передачі файлів у перевірку: створи локальний каталог з
`manifest.json`, `station.json` і точними файлами двох сесій та
кадрів. Manifest: `{"schema":"stock-station-captures-1","files":[…]}`;
кожний рядок має `name`, `sha256`, `bytes` і `role` (`transcript`,
`recording` або `frame`). Передай незалежно зафіксований хеш маніфесту:

```sh
python3 -I -S -B research/omega-armageddon/native/capture_review.py \
  LOCAL_CAPTURE_DIR PINNED_MANIFEST_SHA256
```

Не включати необов’язкові зайві файли; ті самі байти кадру не можуть
підтверджувати дві сесії. Хеш підтверджує цілісність, а не факт
зйомки на справжньому пристрої.
