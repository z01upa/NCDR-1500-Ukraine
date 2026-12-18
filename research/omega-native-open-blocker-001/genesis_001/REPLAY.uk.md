# GENESIS · відтворення без носія для встановлення

Працювати з точним базовим комітом, власними законними оригіналами і локальними каталогами. Нижче не створюється ISO. Для штатних ізольованих викликів потрібні Python 3.12 і PyPcode 3.3.3. Вихідний NK у наявному проєкті використовується як дані: не завантажувати блок і не запускати оновлення.

```sh
# P — поточний каталог GENESIS; R — корінь checkout.
G="$R/research/geometry_breakthrough"
D="$R/research/omega-native-open-blocker-001"
python "$G/astra_final_breakthrough/decode_nk.py" "$OWNED_NK" --out "$PRIVATE/decoded"
python "$G/astra_final_breakthrough/analyze_image.py" "$PRIVATE/decoded"
python "$P/restore_sections.py" "$PRIVATE/decoded/addressed_image.bin" \
  "$G/module_recovery_v13/recover_modules.py" --local-only-output "$PRIVATE/modules"
python "$P/regional_metadata.py" "$ORIGINAL_EIGHT" --private-header-directory "$PRIVATE/stock-headers"
python "$P/native_header_projection.py" "$PRIVATE/modules" "$D/one_road" "$PRIVATE/stock-headers"
python "$P/native_format_corpus.py" "$PRIVATE/modules" "$D/one_road/s4_field_291.py" \
  "$ORIGINAL_EIGHT" "$H6_DUAL_ARCHIVE" "$D"
(cd "$P" && python -B -m unittest -v test_native_open_transaction)
```

`$ORIGINAL_EIGHT` містить рівно піновані оригінальні видання або їхні початкові частини 7z, як їх використовує `regional_metadata.py`. Не класти в GitHub відновлені ROM секції, сирі заголовки, повні диски або приватні карти. `676` дескрипторів включають два порожні; відновлено `674` непорожні секції. Відновлення байтів не є запуском ОС.

Окремі відтворювані контроли: [холодна реєстрація](REGISTRATION-CUT.uk.md), [23 ресурси](MINIMUM-RESOURCES.uk.md), [FILESYS/W32A](FUNCTIONAL-RUNTIME.uk.md), [походження байтів MP0](PHYSICAL-WITNESS.uk.md), [вимкнена транзакція](FIRST-AUTHOR-TRANSACTION.uk.md). Квитанції H26 належать попередній кампанії; запуск GENESIS не перезараховує той результат як живий сеанс.

**NO_GO.**
