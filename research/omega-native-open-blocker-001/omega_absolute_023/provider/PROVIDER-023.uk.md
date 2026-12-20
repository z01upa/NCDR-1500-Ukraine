# OMEGA 023: як передати точний клієнт уповноваженій OEM-лабораторії

**BLOCKER 001 / NO_GO.** Доступ до ліцензованого Siemens NCDR 1500 Export SDK для Windows CE 2.12 SuperH-4 **не встановлено**. Не отримано ані збірки цільового клієнта, ані дозволеного штатного середовища для його виконання. Публічні документи нижче не містять SDK, BSP або твердження, що хтось погодився їх надати.

## WIN-023-SDK-PROJECT: готовий спосіб підготувати проєкт, не вивозячи SDK з OEM-лабораторії

Попередній етап перевіряв сім файлів, але не додавав їх у проєкт IDE. Новий [компонент](compose_sdk_project.py) вбудовує **чотири точні .c та три .h** в копію справжнього порожнього прикладного проєкту DSP/VCP, коли власник SDK надасть такий шаблон. Не підміняє вибір платформи: не генерує windows.h, прапорці компілятора, CRT, імпорти, правила лінкування, компоненти Siemens чи PE. Первісний файл не модифікується. Можна надіслати власнику SDK тільки наші відкриті джерела і попросити провести дві чисті збірки на його ліцензованій станції; одержувати сам SDK у такому разі не обов'язково.

Вузький вхід: **один** текстовий проєкт VC6 DSP або eVC3 VCP із єдиним порожнім target, без джерел та індивідуальних build steps. Його має створити відповідальний оператор за **справжньою ідентифікованою конфігурацією** SDK. Порожній зразок іншої платформи також можна перетворити структурно; це **не кваліфікація** платформи. Файл результату зберігає basename, нелатинські байти, розриви рядків, усі конфігурації й опції. Якщо дійсний OEM-проєкт має обов'язкові відносні залежності поза його каталогом, відповідальний оператор мусить відтворити їх звичне розташування у своєму приватному робочому дереві; інструмент не переносить SDK або допоміжних бібліотек. Якщо експорт використовує інший формат, потрібна штатна процедура імпорту цих самих семи джерел. Жодних root/domain/registry налаштувань.

**Використання.** На сучасній машині підготовки з Python 3, не на NCDR. BASE — чистий checkout коміту O22 5a02c1584d0ba7ffebcbe4099cb7224b9961d958. TEMPLATE — приватний, порожній, згенерований OEM SDK проект. OUT має бути відсутнім; існуючі файли не перезаписуються.

```sh
cd research/omega-native-open-blocker-001/omega_absolute_023/provider
O23_BASE="$BASE" python3 -B -m unittest -v test_sdk_project
python3 -B compose_sdk_project.py --base "$BASE" --template "$TEMPLATE" --fresh "$OUT"
sha256sum -c SHA256-PROVIDER-023.txt
```

Інструмент вставляє записи SOURCE біля кінця target, перечитує проєкт та перевіряє побайтове відновлення шаблону після вилучення **виключно** вставленого діапазону. Перевіряє сім вихідних файлів пінованим модулем O22; у кінці створює PRIVATE-PROJECT-023.json. У разі помилки неповний приватний каталог **не є результатом**; наступний прохід починати в новому порожньому місці. Нічого з приватного SDK не слід публікувати. [Протокол тесту](SDK-COMPOSITION-023.log): дві незалежні підготовки для кожного з LF та CRLF (разом чотири), правильне виділення чотирьох одиниць компіляції, сім джерел, відмова для зайнятого каталогу, непорожнього, неоднозначного та пошкодженого проєкту. Форматні фікстури авторські, не Windows CE SDK. Відкриття результату реальною eVC/VC6 IDE не перевірено. Жодного цільового чи стороннього виконуваного файла не запускали.

## ERR-023-SDK-CHANNEL: документи і межі придбання

| Перевірене першоджерело | Практичний наслідок | Чого воно не доводить |
| --- | --- | --- |
| [Microsoft, анонс Platform Builder 2.12, 28.09.1999](https://news.microsoft.com/source/1999/09/28/microsoft-announces-availability-of-windows-ce-platform-builder-2-12/) | У виробника існував механізм Export SDK. Потрібен експорт під цільовий пристрій або та сама конфігурація/BSP, з якої його можна штатно створити. | Публічної дистрибуції Siemens Export SDK. |
| [Microsoft, Windows Embedded Enterprise Overview, таблиця Embedded Product Life Cycle, с. 11](https://download.microsoft.com/download/5/A/E/5AE5C363-E91C-401C-86A7-D817956DF629/WindowsEmbedded_Enterprise_Overview.pdf#page=11) | Для Windows CE 2.12 вказано загальну доступність 31.08.1999 і дату завершення дистрибуції продукту 31.08.2014. Розумна мета запиту сьогодні — архів/наявний ліцензіат. | Що вказана дата припинила всі права попередніх ліцензіатів або що жоден дозволений архів не існує. |
| [Microsoft, Additional Licensing Provisions for CE 2.12 runtime licenses, §§1–2, копія у дистриб’ютора Avnet](https://my.avnet.com/wcm/connect/39834b74-b603-4796-a2e1-81d29f846706/SILICA_Microsoft_WECE_ALP_CE_212.pdf) | Умови розрізняють runtime та раніше отримані матеріали. У цих умовах придбання runtime **не передбачає** надання нової копії deliverables. Не купувати runtime COA як заміну інструментам. | Конкретного договору, фактичного права розповсюдження саме цього SDK або повноважень нашого проєкту. |
| [Microsoft Visual Studio subscription support](https://visualstudio.microsoft.com/subscriptions/support/) і [доступні завантаження](https://learn.microsoft.com/en-us/visualstudio/subscriptions/software-download-list) | Поставити запитання про точний історичний SKU/носій і можливість відновлення за вже наявними правами. | Що нова підписка надасть це ПЗ, чи що загальний набір містить SDK Siemens. |
| [Microsoft, контакти авторизованих IoT-дистриб'юторів](https://learn.microsoft.com/windows/iot/iot-enterprise/windows-iot-distributors) і [канал ліцензування Avnet](https://my.avnet.com/msembedded/licensing/licensing/) | Для наявного ліцензіата можливий запит про попереднє entitlement чи уповноважений архів. Робити запит до придбання. | Що сучасний дистриб'ютор продає або зберігає PB 2.12 / SDK Siemens. |
| [VDO Aftermarket / AUMOVIO, imprint](https://aftermarket.vdo.com/en-en/general-information/imprint/) і [технічний контакт](https://aftermarket.vdo.com/en-en/services/hotline/) | Просити **переспрямувати** до відповідального OEM-архіву або запропонувати виконати дозволену збірку у них. | Що одержувач є правовласником конкретного SDK чи має його копію. |

**Три незалежні передумови:** (1) OEM-специфічний експорт або документовано еквівалентний набір headers/CRT/import libs із підтвердженою конфігурацією цієї плати; (2) ліцензовані compiler/linker для потрібного CE ABI; (3) дозволений, документовано сумісний стенд/звичайний спосіб запуску, окремий від SDK. Станом на цей прохід жоден повний комплект для NCDR у наданих матеріалах не знайдено. SH4-підтримка, одна назва shcl.exe, схожі імпорти чи PE/COFF machine 0x01A6 окремо не встановлюють сумісності. VC6 й eVC3 в історичному контролі O22 не є доказом версії IDE для Siemens. Декларація /subsystem:windowsce,2.12 не є доказом походження.

## Дві готові чернетки. Нічого не надіслано

**До підрозділу архіву/підтримки VDO або через уповноважений сервіс Opel.**  
Subject: Legacy Siemens NCDR 1500 – SDK reference or in-house read-only test build

> We are documenting interoperability of a privately owned legacy navigation unit. Could you identify the archive custodian and the exact Windows CE 2.12 SuperH‑4 application SDK/export for the Siemens NCDR 1500, including the hardware/software revision identifiers needed to select it? We are not requesting firmware or confidential design files. If the SDK cannot be distributed, could an authorised laboratory instead compile seven published application source files twice, using the unchanged native project settings, and provide non-proprietary build results within its licence? Please distinguish a verified archival reference from a possible lead and tell us whether a normal non-flashing execution and observation procedure exists. No licence keys or proprietary SDK binaries need to be sent.

**До Microsoft Visual Studio subscriptions або уповноваженого Embedded-дистриб’ютора.**  
Subject: Archival entitlement and part identification – Platform Builder 2.12, CE SuperH toolset

> Is there an authorised media-recovery or archival referral process for an already entitled Windows CE Platform Builder 2.12 customer? We need the period-correct host compiler/linker supporting SH‑4 Windows CE and documentation of which development-tool release accepts a device-specific OEM Export SDK. Please identify the development SKU/media, required proof of entitlement, and whether supply is still possible. We are not seeking runtime COAs, keys, an unlicensed download, or a guarantee that a generic toolkit includes the Siemens SDK. If archived tooling cannot be supplied, please advise whether a licensed partner can perform a source-only application build.

## Критична послідовність приймання

1. Оператор підтверджує приватно походження, модель/ревізію, назву платформи, версії SDK/IDE/компілятора/лінкера та підстави для використання. Не публікувати SDK, ліцензію, персональні дані чи серійні номери.
2. Дві незалежні чисті збірки з тими самими сімома джерелами; зафіксувати службові версії, фактичну конфігурацію й параметри, SHA-256 входів/чотирьох OBJ/PE і результати окремо. Не плутати часові мітки двох PE з відмінністю ABI. Без заяви володаря SDK сама можливість структурувати проєкт не є кваліфікацією.
3. Застосувати [незмінений O22 products](../../omega_absolute_022/provider/provider_sdk_inputs_022.py); незалежно перевірити machine, CE subsystem і всі фактичні імпорти. Статична перевірка не підтверджує завантаження програми чи працездатність FILESYS.
4. Лише на справжньому дозволеному стенді пройти [O21 протокол](../../omega_absolute_021/provider/PROVIDER-021.uk.md). У кожному з двох незалежних OEM-сеансів: зафіксовані штатні FILESYS/W32A і потік, штатний handle, 64 + 6 599 байтів через **цей самий** handle, EOF, close, друге open з незалежним порівнянням повного вмісту, штатна відмова для відсутнього файла. Очікуваний SHA-256 контрольного ROM-файла з попереднього офлайн-еталону: b34d0458dcc30cc9a130520969ba66a8de5f06e3d605b61540ebf3263328c77e. Це не результат нового W32A-читання.
5. До цього не рахувати CDFS mount, 23 BeNeLux-файли, Data Manager, SetDestination/RouteCalculation або графічний контекст Atlas як досягнення. Нуль нових штатних критеріїв. Не проводити перепрошивання, не створювати ISO та не використовувати для водіння.
