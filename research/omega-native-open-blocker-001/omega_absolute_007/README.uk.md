# OMEGA ABSOLUTE 007

База: `2875b66de35029b05fa3d7714e6a9797087bbc90`. **BLOCKER 001 / NO_GO**. Це відокремлена лабораторна гілка. Не містить сирих ROM, карт, картографічних ISO або матеріалів для оновлення пристрою. Офлайн, ізольоване штатне виконання, синтетична емуляція та живе приймання мають різні критерії.

- `ACCEPTANCE-007.json`: 17 приймальних етапів. Перші два розділені: реальна реєстрація W32A, потім дескриптор і 64 байти в тому самому холодному сеансі.
- `REGRESSION-217-REPLAY.json` і `regression/`: окремі прогони 125 тестів 006 та 217 попередніх із точними входами. У кожному з двох циклів 342 тести без пропусків. Це повтор регресій, не нові функціональні результати.
- `ORIGINAL-MEDIA-LAYOUT.json` і `ORIGINAL-MEDIA-INDEPENDENT.json`: нова перевірка восьми пінованих носіїв ґрунтується на фактичних extent із Primary Volume Descriptor і Joliet, а не лише на іменах. Усі 899 фізичних записів файлів збігаються між двома просторами імен; 184 записи в DB мають однакові імена без урахування регістру і ті самі extent. Незалежний libarchive підтвердив кількість і сумарний логічний розмір. `4M.DAT` видно лише на трьох із восьми видань; це контрприклад універсальності складу носія, не висновок про обов’язковість для конкретного пристрою.

[Результати шести напрямків і критичний шлях](RESULTS.uk.md) · [Нові публічні OSM-контролі](osm-controls/OSM-CONTROLS.uk.md) · [SHA-256](SHA256-MANIFEST.json).

## Повтор контрольних експериментів

```sh
python -B -m unittest -v test_acceptance_007 test_media_layout_007
python -B media_layout_007.py "$OWNED_ORIGINAL_EIGHT" | cmp - ORIGINAL-MEDIA-LAYOUT.json
python -B media_libarchive_readback_007.py "$OWNED_ORIGINAL_EIGHT" ORIGINAL-MEDIA-LAYOUT.json
python -B acceptance_007.py . | cmp - ACCEPTANCE-007.json
```

`$OWNED_ORIGINAL_EIGHT` має містити точні `CD_7178.iso`, `CD_7182.iso`–`CD_7188.iso` із SHA-256 квитанції. Службовий CD не входить до експерименту. Другому читачу потрібен системний libarchive; його версія наведена у квитанції.

Регресії: дотриматися [інструкцій OMEGA 006](../omega_absolute_006/README.uk.md) і підготувати два приватні еталони через `rom_reference.py` та `benelux_reference.py`. Для 125 тестів із каталогу 006 задати `MF006_REPO`, масив локальних входів `MF006_ROM_TEST_INPUTS` та `MF006_CAPTURE_INTEROP_INPUTS` у порядку [ROM-REFERENCE.uk.md](../omega_absolute_006/ROM-REFERENCE.uk.md); виконати `python -B -m unittest -v` з `PYTHONHASHSEED=111` і `619`. Дві збірки/217 старих тестів виконує незмінений `replay_baseline.py`.

Штатні перевірки Siemens не змінювалися. Хостові еталони не можуть замінити дескриптор, живий провайдер, графічний кадр або маршрут.
