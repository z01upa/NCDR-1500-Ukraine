# Чи усуває новіша версія QEMU ранню межу запуску?

Статично порівняно первинний hw/sh4/sh7750.c для [10.0.13](https://github.com/qemu/qemu/blob/v10.0.13/hw/sh4/sh7750.c#L212-L264), [11.0.0](https://github.com/qemu/qemu/blob/v11.0.0/hw/sh4/sh7750.c#L212-L264) і [11.1.3](https://github.com/qemu/qemu/blob/v11.1.3/hw/sh4/sh7750.c#L212-L264). Кожне джерело піновано SHA-256.

- У всіх трьох немає гілок **16-бітного запису WTCSR/WTCNT** та **32-бітного читання PTEA**; гілки за замовчуванням повідомляють помилку й викликають abort(). PTEA *записується* окремою гілкою з маскою 0x0F. Працездатність запису не підтверджує читання. BCR1, PTEH, MMUCR та INTEVT використано як позитивні контроли.
- У цій одиниці трансляції BCR1 лише оголошено, прочитано і записано. Збіг readback сам по собі не підтверджує перемикання зовнішньої шини.
- Це **статичний** результат для зазначених тегів, не виконання 11.x і не універсальний висновок для всіх збірок. Навіть коректні стандартні on-chip регістри не замінюють OEM reset→handoff і поведінку Siemens.

Відтворення:

```sh
mkdir -p "$PRIVATE/qemu"
for tag in v10.0.13 v11.0.0 v11.1.3; do
  curl -fLsS "https://raw.githubusercontent.com/qemu/qemu/$tag/hw/sh4/sh7750.c" -o "$PRIVATE/qemu/$tag.c"
done
python -B qemu_source_contract.py "$PRIVATE/qemu"
```

Нормативний опис: [Renesas SH7750/SH7750S/SH7750R, PTEA R/W](https://www.renesas.com/en/document/mah/sh7750-sh7750s-sh7750r-group-users-manual-hardware#page=126).

