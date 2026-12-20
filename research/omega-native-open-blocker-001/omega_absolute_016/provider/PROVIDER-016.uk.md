# OMEGA 016 · незалежний файловий конвеєр і межа OEM-провайдера

**BLOCKER 001 / NO_GO.** База: `1d0c3bd4f7d58ca0e9b35afd0eaf8d378a296880`. Виконані операції належать **Linux**, а не Windows CE. Штатні FILESYS, W32A/W32H, CDFS, Data Manager, повний маршрут і кадр не підтверджені. Жодного нового приймального GATE, ISO чи фізичної перевірки.

## Достовірна межа штатного конвеєра

| Стадія | Уже підтверджено | Що ще треба спостерігати в одному штатному сеансі |
| --- | --- | --- |
| NK, процес, потік | Створення й вибір першого потоку в окремому стенді [OMEGA 010](../../omega_absolute_010/system-core/SYSTEM-CORE-010.uk.md). Проби SH‑4 у 011–014 і відкритий Linux у 015 не встановлюють причини окремої OEM-відмови. | Штатне продовження ініціалізації на сумісній платформі до фактичного запуску служби. |
| FILESYS ↔ COREDLL | У відокремлених префіксах [GENESIS 002](../../genesis_002/filesys.lifecycle.uk.md) `InitializeCriticalSection` передує W32A; статично звірено залежності від подій, алокатора й ініціалізації сховища. [GENESIS 001](../../genesis_001/FUNCTIONAL-RUNTIME.uk.md) і [OMEGA 005](../../omega_absolute_005/CE-NATIVE-EXECUTION.uk.md) відокремили точки входу, процесну ідентичність та прив'язані імпорти від реально запущених служб. | Не назва модуля або заповнений кеш, а повернення штатної ініціалізації, жива реєстрація й фактичний клієнтський виклик `CreateFileW`. |
| ROM через W32A/W32H | Каталожне ordinal 4, `\Windows\LK841_17.fnt`, 6 663 байти в [OMEGA 008](../../omega_absolute_008/system-storage/STORAGE-008.uk.md); повернений metadata-запис не є відкритим файловим об'єктом. [OMEGA 009](../../omega_absolute_009/system-storage/STORAGE-009.uk.md) не встановила живе читання. Еталони [OMEGA 006](../../omega_absolute_006/ROM-REFERENCE.uk.md) офлайн; [OMEGA 007](../../omega_absolute_007/native-rom/ROM-PROBE.uk.md) підготувала клієнт і окрему перевірку доказів, але не виконала їх на CE. | Походження дескриптора з того самого запуску та той самий об'єкт протягом читання 64 + 6 599 байтів. Незалежно звірити всі 6 663, EOF, відсутній файл, закриття й нове відкриття. Цього ще немає. |
| CDROM → CDFS/HFSD | Статично: W32A відкриває за шляхом (клас 20, метод 9); номер 7 у читанні може зустрічатися для W32H **або** HFSD. CDFS окремо вимагає змонтованого тому й файлового об'єкта у процесі-власнику ([GENESIS 002](../../genesis_002/filesys.lifecycle.uk.md), [опис Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms923974(v=msdn.10))). [013](../../omega_absolute_013/storage/STORAGE-013.uk.md) та [014](../../omega_absolute_014/storage/OPTICAL-GENERATION-014.uk.md) підтвердили читання й зміну поколінь в авторському, а не штатному оптичному гості. | Фактичне штатне монтування і простежена видача файлу через CDFS, з прив’язкою до конкретного тому й циклу вставлення. Номер класу, коректний ROM-дескриптор або прочитані сектори самі нічого з цього не доводять. |
| Data Manager, маршрут і Atlas | Статичні [межі провайдера](../../001D-PROVIDER-ORIGIN.uk.md), [межі відкриття MF004](../../map_factory_004/NATIVE-OPEN-BOUNDARIES.uk.md), [маршрут 015](../../omega_absolute_015/navigation/NAVIGATION-015.uk.md) і [графічний компонент 015](../../omega_absolute_015/atlas/ATLAS-LABEL-015.uk.md) не довели штатну доставку ресурсів. | Реально зареєстрований регіон і відкриті MP0/FEA/адресні дані з цієї редакції. Маршрут окремо потребує живого контексту поточного потоку та провайдера, Atlas окремо потребує живого графічного об'єкта й поверхні. |

Джерельна специфікація описує звичайні [CreateFile (CE 3.0)](https://learn.microsoft.com/en-us/previous-versions/ms959950(v=msdn.10)), [ReadFile](https://learn.microsoft.com/en-us/previous-versions/ms961338(v=msdn.10)), [SetFilePointer](https://learn.microsoft.com/en-us/previous-versions/ms961487(v=msdn.10)), [CloseHandle](https://learn.microsoft.com/en-us/previous-versions/ms959878(v=msdn.10)) і передачу файлового об'єкта драйвером. Новіша документація вказує потрібну форму виклику, не її фактичне повернення в OEM 2.12.

## Новий виконаний компонент

`fileprobe_posix_016.c` працює з авторським звичайним файлом, що має Unicode-ім'я. Runner створює ізольовані каталоги, запускає скомпільовану програму, зіставляє **фактичні** системні повернення й байти, а потім віддає обмежене вікно споживачеві тільки за ідентичного контексту. Прив’язка охоплює **межу доказу, сеанс, процес, потік, SHA-256 джерела, покоління відкриття та ідентичність конкретного файлового об'єкта**. Біти даних не підставляються в C, а незалежний оракул на Python перевіряє їх після читання. Це не підпис і не засіб підтвердити автентичність OEM-служби.

- **22 реальні події** на незмінному вході: два незалежно відкриті дескриптори з окремими позиціями, явний конфлікт `flock` на третьому відкритті, справжні 64 + 6 599 байтів через початковий дескриптор, 11 байтів із хвоста при запиті 19, EOF 0, відхилене позиціонування до початку, закритий дескриптор `EBADF`, відсутній файл `ENOENT` і повторне повне читання з позиції 0.
- **23 події** на причинному контрприкладі. Поки початковий дескриптор відкрито, у лабораторному каталозі справжній `rename` замінює файл під тим самим ім'ям. Початковий дескриптор продовжує читати старі 6 663 байти, а повторне відкриття повертає новий файловий об'єкт. Розмір і перші 64 байти однакові; змінився рівно один біт за зміщенням **4097**. **Однакове ім'я, розмір, префікс і той самий процес не доводять, що ресурс той самий.** Модель не переносить поведінку `rename` чи `flock` на Windows CE.
- **22 події** на усіченому вході. Збіг 64-байтового префікса та справжній EOF не компенсують відсутній останній байт повного читання.
- **7 перевірених відмов** у конвеєрі: змішаний сеанс, підміна файла при незмінних шляху/довжині/префіксі, усічення, те саме джерело з іншого сеансу, повторне відкриття з тим самим вмістом, повторне відкриття зі зміненим вмістом і вихід діапазону за EOF. Відмови споживача перевірено на результатах реально знятих трас. Програма не трактує Linux `flock` як Win32 `dwShareMode`.
- [OMEGA 015 Linux](../../omega_absolute_015/system/SYSTEM-015.uk.md) уже перевірила звичайні `open/read`, `dup`, `fork` та EOF. Новий причинний доказ тут стосується зміни об'єкта за тим самим шляхом і адресної прив’язки вікна до цього об'єкта. Не зараховуємо повторені базові API як новий прорив.

Первинні контракти Linux: [open](https://man7.org/linux/man-pages/man2/open.2.html), [rename](https://man7.org/linux/man-pages/man2/rename.2.html), [flock](https://man7.org/linux/man-pages/man2/flock.2.html). `PROVIDER-DEPENDENCIES-016.json` фіксує, що треба передати графічному та маршрутному споживачам; `PROVIDER-FILE-016.json` не дозволяє заявити їхню штатну готовність з цього тесту.

## Незалежний Win32-напрям і межі доступності

- `fileprobe_016.c` використовує звичайні [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew), [ReadFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-readfile), `SetFilePointer` та `CloseHandle` на авторському файлі. Дві незалежні кроскомпіляції дали однаковий PE32+ x86‑64 SHA-256 `2800f89b525f4d5c8a14ea7e6c38cbb4c5d98ac7a78ce8a61ec255643299c57a`, імпорти підтверджено звітом лінкера/objdump. Це **лише** збірка настільного Win64, не виконання і не PE32 SH‑4 CE. Оригінальні OEM-бібліотеки не підмінялись.
- [Debian Wine 10.0](https://packages.debian.org/stable/wine64) повідомив версію. Першому запуску заважала відома [помилка пакунка з TMPDIR](https://bugs.debian.org/1110936). Після нормалізації оточення справжній `wineserver64` не мав можливості створити локальний сокет цього середовища: `Operation not permitted`. Клієнт Win64 не виконався. Це обмеження стенда, не результат Win32-сумісності й не доказ помилки OEM. Не змінювали захищені параметри чи системні стани.
- [Platform Builder / eMbedded Visual Tools](https://learn.microsoft.com/en-us/archive/msdn-magazine/2001/january/windows-ce-embedded-visual-tools-3-0-provide-a-flexible-and-robust-development-environment) документує окремі SDK й відмінності емуляторів від пристроїв. [Platform Builder CE .NET](https://learn.microsoft.com/en-us/archive/msdn-magazine/2002/july/windows-ce-net-new-version-offers-revamped-platform-builder-improved-tools-enhanced-api-and-source-code) документує x86-емулятор, а [CE 6.0](https://learn.microsoft.com/en-us/archive/msdn-magazine/2006/december/mobilize-explore-the-new-features-in-windows-embedded-ce-6-0) — інший OAL/ядро та ARMv4I-емулятор. Жодна з цих документованих конфігурацій не підтвердила наявність сумісного SDK та живої SH‑4 Siemens CE 2.12. Підміни .NET, CE6, Wine чи Linux замість OEM не робили.

## Відтворення

З каталогу цього пакета, Linux, Python 3.12+, звичайний GCC (перевірено 14.2.0), тимчасовий директорій на локальній файловій системі з підтримкою `flock`. Потрібні тільки згенеровані дані, не ROM/ISO.

```sh
set -e
sha256sum -c SHA256-PROVIDER-016.txt
work=$(mktemp -d)
PYTHONHASHSEED=307 python -B -Werror provider_contract_016.py run --scratch "$work/a" > "$work/a.json"
PYTHONHASHSEED=941 python -B -Werror provider_contract_016.py run --scratch "$work/b" > "$work/b.json"
cmp "$work/a.json" "$work/b.json"
cmp "$work/a.json" PROVIDER-FILE-016.json
python -B -Werror -m unittest -v test_provider_contract_016
```

Дві незалежні локальні збірки/серії, **67 реальних подій** за серію, **12/12 модульних перевірок**. Квитанція `PROVIDER-FILE-016.json` SHA-256 **`2c244184606200074ed484748fd46828833bbd534dbd9ab0dbb1a3a48b106306`**. Окремі прогони не публікують приватні PID/TID, nonce, адреси, сирі буфери, вміст носіїв або локальні шляхи.

Необов'язкова статична кросзбірка Win64 на Debian amd64: `DEBIAN-WIN64-PINS-016.txt` містить піновані шляхи й SHA-256 пакунків, звірені з підписаним Debian trixie InRelease та його індексом Packages. Для кросзбірки достатньо Binutils та MinGW, рядки Wine є походженням невдалої перевірки виконання.

```sh
P=$PWD
D=$(mktemp -d)
mkdir -p "$D/debs" "$D/toolchain"
while read -r pin path; do
  case "$path" in */wine/*|*/libz-mingw-w64/*) continue ;; esac
  dest="$D/debs/${path##*/}"
  curl -fsSL "https://deb.debian.org/debian/$path" -o "$dest"
  printf '%s  %s\n' "$pin" "$dest" | sha256sum -c -
  dpkg-deb -x "$dest" "$D/toolchain"
done < "$P/DEBIAN-WIN64-PINS-016.txt"
T="$D/toolchain/usr/bin/x86_64-w64-mingw32"
python -B -Werror "$P/provider_contract_016.py" build-win64 \
  --cc "$T-gcc-posix" --objdump "$T-objdump" --output "$D/probe-a.exe" > "$D/win-a.json"
python -B -Werror "$P/provider_contract_016.py" build-win64 \
  --cc "$T-gcc-posix" --objdump "$T-objdump" --output "$D/probe-b.exe" > "$D/win-b.json"
cmp "$D/probe-a.exe" "$D/probe-b.exe"
cmp "$D/win-a.json" "$D/win-b.json"
cmp "$D/win-a.json" "$P/WIN64-BUILD-016.json"
```

Статична Win64-квитанція SHA-256 `5ed689221088eb29977c4119355b81a1e8c43864f2712f746fc79b792716d277`. Бінарний файл до репозиторію не входить. Жодне з порівнянь не дає права змінити NO_GO. Для наступної штатної спроби пріоритет — законне й уже сумісне завантажене середовище, реальна реєстрація та справжнє файлове виконання; не повторювати оптичні, арифметичні чи офлайн-перевірки замість цього доказу.
