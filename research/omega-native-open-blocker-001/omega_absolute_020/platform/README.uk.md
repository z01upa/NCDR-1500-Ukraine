# OMEGA 020 · повний A/B для QEMU SH‑4

Зібрано дві повні виконувані програми QEMU 11.1.4 для цілі `sh4-softmmu`
з одного Debian-джерела, з однаковою конфігурацією. Зміна між A і B:
раніше зафіксований [кандидат OMEGA 019](../../omega_absolute_019/platform/qemu-tmu-pending-candidate.patch).
Вимкнення встановлення невикористаних firmware blobs і збірка наявних DTS за
допомогою штатного `dtc` потрібні для Debian `+ds`. Бінарники, образ OEM і диски в Git не публікуються.

```sh
bash build-tmu-ab.sh /path/to/pinned-omega019
```

[Піновані входи й отримані бінарники](BUILD-AB.json). [QTest A](QTEST-stock.json)
відтворює втрату UNF, [QTest B](QTEST-patched.json) підтверджує контракт
збереження UNF при маскуванні. Окреме виконання авторського SH‑4 гостя
відрізняє стан регістра від фактичного переходу у вектор IRQ.
Не переносити ці результати автоматично на Windows CE або фізичну плату.

Після складання перейдіть у каталог із `qemu-stock` і `qemu-patched`.
Команда (де `P` — шлях до цього каталогу звіту, а `BASE019` — захищений checkout):

```sh
export LD_LIBRARY_PATH="$PWD/sysroot/usr/lib/x86_64-linux-gnu"
PYTHONHASHSEED=441 python3 -B "$P/irq_ab_020.py" \
  --repo "$BASE019" --tools sysroot/usr/bin --data qemu-11.1.4/pc-bios \
  --stock qemu-stock --patched qemu-patched --qtest > irq-441.json
# Повторіть із PYTHONHASHSEED=947, звірте cmp.
```

Обидва прогони дали ідентичну [квитанцію](IRQ-AB.json). Після
переповнення при UNIE=0 авторський гість **зупинив таймер** і лише тоді
дозволив IRQ. У A обробник не викликано; у B виконано рівно один перехід
до обробника, який записав `INTEVT=0x400` і очистив UNF. На вже дозволеному
таймері обидві збірки дали по одному IRQ, без запуску таймера — жодного.
Ін'єкцій IRQ із хоста не було.
