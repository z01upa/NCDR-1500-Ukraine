# OMEGA 023: що ідентифіковано на реальному NCDR 1500

**Підтверджено заводські ідентифікатори головного блока на одному незалежному зразку. Ревізію головної плати, її адресний декодер та штатний холодний запуск не підтверджено. BLOCKER 001 / NO_GO.**

## Новий факт: ідентифікатори на корпусі, а не перелік продавця

На [фото етикетки](https://img.kleinanzeigen.de/api/v1/prod-ads/images/d4/d4719283-f30a-44e4-869d-c35514c695fc?rule=%24_59.AUTO) в одному кадрі видно заводську наклейку зверху на головному блоці й край його передньої панелі. Додаткове [фото спереду](https://img.kleinanzeigen.de/api/v1/prod-ads/images/2d/2dbb9a8d-9c9e-4250-be31-3875f0f03ed4?rule=%24_59.AUTO) показує позначення **SIEMENS NCDR 1500**. Обидва з [одного первинного оголошення з власними фото, 08.12.2025](https://www.kleinanzeigen.de/s-anzeige/cd-autoradio-navi-siemens-opel-astra-g-siemens-ncdr1500/3267755325-223-2123); це **один**, не два незалежні екземпляри.

| Де видно | Що прочитано |
|---|---|
| Вгорі етикетки | GM; SIEMENS; 313203739 |
| Номер та тип | No. 9226471; Type: NCDR1500 |
| Код та нижній рядок | UR6; 5WK76630 |

Серійний номер не потрібен і не транскрибується. Цей набір позначень можна точно вказати в архівному запиті замість пошуку лише за «NCDR». Це **не** номер внутрішньої PCB, не маркування процесора і не атрибуція екземпляра власника. Зображення з каталогів продавців, на яких одного з цих полів не видно, не вважаємо самостійним підтвердженням.

## Два контрприклади змішуванню модулів

1. Прайси Opel Astra від [06.12.2002, с. 8](https://www.opel-team-niedersachsen.de/media/files/Astra-G-2002-12-06.pdf#page=8) і [26.06.2003, с. 8](https://www.opel-team-niedersachsen.de/media/files/Astra-G-2003-06-26.pdf#page=8) відносять опцію UR6 до NCDR 1500 і вказують розташування додаткової телематики з телефоном у бардачку. Позначення постачальника переходить від Siemens до Siemens VDO. Це два датовані видання виробника на сторонньому архівному сайті, **не** два зразки плати. Зміна торгової назви не доводить зміни кремнію або адресної карти; номер блока телематики не є номером CPU-плати головного блока.
2. [Публікація власника Vectra B, 10.02.2016](https://driver.top/exp/321710/), містить [фото звороту кольорового дисплея](https://driver.top/images/exp/2023-03-24/6277a9f97c1205afdf0ff1ffc40945e2.webp) й [окремий кадр складових комплекту](https://driver.top/images/exp/2023-03-24/141062eb03382a0cee9f5cff5e3a0fe6.webp). Рядки **GM 09 136 102, KQ, 5WK7 827, Colour** видно на етикетці саме дисплея. Вони **не** стосуються плати радіо. Фото переглянуто; окремий запит на точні байти отримав HTTP 403, тому не наводимо удаваний файловий SHA. Фото з обох колекцій і заводські PDF не перевидаємо.

## Стан апаратної сумісності

| Доказ | Висновок та межа |
|---|---|
| [OMEGA 022 на точній базі](https://github.com/z01upa/NCDR-1500-Ukraine/blob/5a02c1584d0ba7ffebcbe4099cb7224b9961d958/research/omega-native-open-blocker-001/omega_absolute_022/platform/BOARD-022.uk.md) | На тестованих збірках R2D фізична 0x12000000 не має пристрою-відповідача. До звернення за псевдонімом 0xb2000000 компонентний префікс зупинено на PC 0x8c1f4960; це не холодний reset. |
| Загальні TMU, PTEA, TC/SA ITLB/UTLB | Зберігаються попередні результати, але в цьому напрямі 023 нової збірки, запуску чи повтору цих експериментів не було: новий номер виробу не специфікує MMIO. |
| Нові документальні відомості | Можна відрізнити головний пристрій від дисплея і телематики, ідентифікувати контрольний екземпляр для архіву. **Не** можна встановити виробника/тип невідомої мікросхеми, відповіді шини, тактові частоти чи визначити ревізію плати за зовнішнім маркуванням. |
| Штатне середовище | Не отримано карти адресного декодування, умов доступу після reset, документованого початкового стану пам’яті або reset→handoff конкретної плати. Не досягнуто нового OEM PC; Windows CE, FILESYS/W32A, CDFS, Data Manager, RouteCalculation, Atlas та фізичне приймання не підтверджені. |

Номерне шасі має бути зіставлене з **ідентифікатором, ревізією, варіантами монтажу** головної PCB за таблицею застосовності виробника. Для моделювання потрібні щонайменше ідентичність компонента і chip-select, карта адрес/дзеркал, ширина і режим доступу, умови доступності, значення та їх походження при reset, залежності від reset/clock/power і документований handoff. Схема зовнішньої проводки автомобіля або фото чипа самі цього не встановлюють. Без такої специфікації не змінювати QEMU чи OEM і не виставляти «очікуване» значення.

## Як отримати відсутній документ

[Opel Technical Documentation (ред. 11.2025)](https://public-servicebox.opel.com/cgv/OV/DOCTECH_ctc_en.pdf) розділяє Legacy та PSA-based. Офіційний опис доступу до сервісних матеріалів ще не доводить наявності внутрішньої схеми конкретного радіо. Первинний канал: Opel/Stellantis Legacy або авторизований сервіс, який спершу може перевірити номер і ліцензію документа. Другий можливий канал: [AUMOVIO, офіційні контакти](https://www.aumovio.com/en/tools/contact.html). [Історія Continental](https://www.continental.com/en/company/history/milestones/) фіксує придбання Siemens VDO Automotive та виділення Automotive в AUMOVIO. Це аргумент попросити **перенаправити** запит, а не доказ володіння схемою. Передплату та обладнання не купували, нікого не контактували.

**Чорновик технічного запиту (не надіслано):**

> Subject: Documentation reference request — Siemens NCDR1500, GM 9226471, UR6 / 5WK76630
>
> We are identifying the main navigation board of legacy Opel NCDR1500 head units for a read-only compatibility study. A documented reference unit is labelled Siemens 313203739, GM No. 9226471, type NCDR1500, UR6, 5WK76630. Can you identify the applicable main-board assembly and revision range, and the document number, edition and authorised access channel for its board-level functional diagram, external-bus address decoding and reset-to-OS handoff description? In particular, we need to establish whether the device and reset-state contract at physical address 0x12000000 are documented for this assembly. If available, please also identify the corresponding licensed BSP/SDK designation. Vehicle harness pin-outs, display documents and telematics-box manuals are not substitutes. Document identifiers and any licensing constraints are sufficient; no firmware image, security material or proprietary document disclosure is requested. If another organisation maintains these records, a referral would help.

Достатньо **вже наявних** датованих фото зовнішньої етикетки/передньої панелі або документа сервісу з типом, артикулом і версією HW. Особисті номери, VIN та коди не публікувати; розкриття блока, зміни прошивки, нові фізичні журнали чи тестові диски не потрібні. Якщо точна ревізія не зазначена, залишити її невідомою.

## Відтворення без обладнання

[Машинозчитуваний реєстр](BOARD-SOURCES-023.json) має походження, вид і дату кожного датованого джерела, URI, розмір та SHA-256 **п'яти** перевірених документів/фото; приватні оригінали чи вкладення не включено. Повтор у директорії звіту проходить тільки при збігу точних байтів; зміну файлу або мережеву помилку не прирівнювати до збігу.

```sh
python3 - <<'PY'
import hashlib, json, urllib.request
for row in json.load(open("BOARD-SOURCES-023.json"))["verified_sources"]:
    h = hashlib.sha256(); n = 0
    with urllib.request.urlopen(row["url"], timeout=40) as r:
        while chunk := r.read(65536):
            h.update(chunk); n += len(chunk)
    if (n, h.hexdigest()) != (row["bytes"], row["sha256"]):
        raise SystemExit("Source differs: " + row["id"])
    print(row["id"], n, h.hexdigest())
PY
```

Джерельна придатність: фото доводить читабельні маркування на одному зразку; заводський каталог доводить комплектацію; документ сервісу доводить категорії доступу. Жодне джерело не містить внутрішнього адресного декодера. Це не твердження про відсутність такого документа у виробника.
