# GENESIS 002 · FILESYS, AFS і походження дескриптора CDFS

Виконано початкові інструкції, а маршрути видачі та використання дескриптора встановлено статично. **Живого сеансу немає. G1–G8 не прийняті.**

## Системний виклик ще до W32A

- Початок filesys.exe з оригінального E32: RVA 0x39B4, VA 0x139B4. Шлях 0x139B4 → 0x13568 → COREDLL InitializeCriticalSection за **36 кроків** (лічильник VM включає зупинку) дійшов до 0x01FA99BE → 0xFFFFFD65. Це **раніше** за CreateAPISet("W32A"). Слот 78 первинної таблиці NK статично вказує на 0x8C1FE568. Записано нулі у 0x30A00+0/+4/+12; kernel-результат у +8 після повернення на 0x01FA99C2 не записаний. Точка входу виконувалася ізольовано, не запускалася ядром.
- FSDMGR process-attach helper 0x86176C окремо дійшов до 0xFFFFFD65 за **29 кроків**. Зміни обмежені двома ланками порожнього списку й трьома словами **іншого** об’єкта синхронізації, 0x8640A0. Контроль DLL_THREAD_ATTACH на E32-вході FSDMGR повернув **1 за 12 кроків** без запису в дані модуля. Ненульовий результат DLL не доводить process-attach чи реєстрацію.
- Статично, за першою синхронізацією FILESYS потребує CreateEventW, LoadLibraryW("coredll.dll"), чотирьох штатно зв’язаних функцій LocalAlloc, HeapAlloc, LocalFree і HeapFree та ініціалізації сховища. За відсутності необхідної функції є вихід з нулем **до** блоку W32A. Ці виклики не підмінялися і не зараховані як виконані.
- У 0x137A2…0x137B0 FILESYS зберігає результат CreateAPISet за 0x2F5BC **до** RegisterAPISet. Наступна ініціалізація 0x137B4 починається без негайної перевірки результату RegisterAPISet. Ненульовий кеш не доводить, що клієнт уже потрапляє в W32A. Це статичний висновок, кеш не підставлявся.

## W32A приймає ім’я, але не доводить походження дескриптора

COREDLL CreateFileW → 0xFFFFD5EF → клас 20/метод 9 (сервер FILESYS 0x124E8). COREDLL ReadFile (0xFFFFEFFD) і SetFilePointer (0xFFFFEFF7) звертаються до **класу 7**, методів 2 і 5. CloseHandle (0xFFFFFE01) є загальним викликом до об’єкта. На гілці іншої файлової системи після резолюції шляху FILESYS окремо викликає AFS_CreateFileW (0x1266E) і після відкриття SetHandleOwner; внутрішня гілка сховища 0x1262E → 0x1E734 відрізняється. Це встановлено за оригінальними IAT/експортами, без виклику з фіктивним дескриптором.

У FILESYS є власні W32H та FFHN, яким передаються аргументи 0x80000007 і 0x80000008. Ізольований W32H (0x216E8, 19 кроків) реально сформував 14 методів і досяг CreateAPISet, але зупинився на 0xFFFFFDFD. FSDMGR окремо оголошує PFSD (17 методів шляхів/тому), HFSD (14 методів файлових дескрипторів) та FFSD (3 методи пошуку); для HFSD/FFSD теж передає аргументи реєстрації 7/8. Тому ні клас 7, ні читання з внутрішнього сховища не ідентифікують CDFS. Потрібне походження **конкретного** об’єкта файла й спостережуваний dispatch в потрібний FSD.

## Статичний міст від тому CDROM до CDFS-об’єкта

1. CDFS FSD_MountDisk у 0x8738B4 запитує FSDMGR_RegisterVolume з оригінальною назвою CDROM. На іменованій гілці FSDMGR комплектує таблиці callback-ів FSD і в 0x862EEE передає PFSD до RegisterAFS разом з відповідним об’єктом тому. Це не доводить готовність ISO9660.
2. PFSD метод 6 відповідає відкриттю за шляхом. Обидва експорти CDFS FSD_CreateFileW та cdfs_CreateFileW мають єдине тіло 0x873F90. На гілці видачі дескриптора 0x874328 передає виклик FSDMGR_CreateFileHandle; її спільний helper вибирає саме HFSD і в 0x861E00 викликає CreateAPIHandle. Документований контракт вимагає зареєстрованого тому, процесу-власника і контексту файла. Негативні прогони FSDMGR_CreateFileHandle та FSDMGR_CreateSearchHandle без тому повернули 0 за 31 крок кожен, без ядра. Це не універсальна домовленість про коди помилок.
3. Імена й позиції callback-ів HFSD звірено з окремою таблицею експортів CDFS. ReadFile (2) → FSD_ReadFile (0x8743B8); SetFilePointer (5) → FSD_SetFilePointer (0x87452C); CloseFile (0) → FSD_CloseFile (0x8748A0). ReadFileWithSeek (12) є окремим шляхом, а не доказом пари seek/read. Ці callback-и з живим файловим об’єктом не запускалися.

Практичний критерій G3: справжній процес FILESYS, повернення штатних InitializeCriticalSection і CreateAPISet, реєстрація та вхід **реального клієнтського CreateFileW** до W32A методу 9. Критерій G5: той самий клієнт, готовий том CDROM, контекст відкритого MP0 і реально виданий дескриптор HFSD. G6–G8: саме цей об’єкт проходить seek/read, повертає фактичну кількість байтів, а отриманий буфер доходить до штатної декомпресії в тому ж сеансі; окремо перевіряється CloseHandle → FSD_CloseFile.

Документація: [Microsoft про модель до CE 6.0](https://learn.microsoft.com/en-us/archive/msdn-magazine/2006/december/mobilize-explore-the-new-features-in-windows-embedded-ce-6-0), [MyFSD_CreateFileW](https://learn.microsoft.com/en-us/previous-versions/ms958448(v=msdn.10)), [FSDMGR_CreateFileHandle, підтримка з CE 2.10](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms923974(v=msdn.10)), [ReadFile](https://learn.microsoft.com/en-us/previous-versions/ms961338(v=msdn.10)), [SetFilePointer](https://learn.microsoft.com/en-us/previous-versions/ms961487(v=msdn.10)). Адреси, переходи й таблиці тут звірені на точному ROM, а не перенесені з новішої CE.

Відтворення: **python -B filesys.lifecycle.py "$ROM_DECODED_DIR" "$MODULE_RECOVERY_CODE_DIR" "$PINNED_VM_FILE" | cmp - filesys.lifecycle.json**. Потрібен pypcode 3.3.3 і наявний s4_field_291.py з бази GENESIS 001. Два запуски з різними PYTHONHASHSEED дали ідентичний JSON. Немає переносу стану між тестами, підмін системних відповідей чи доступу до інших прошивок. Оригінальні двійкові дані не експортуються.
