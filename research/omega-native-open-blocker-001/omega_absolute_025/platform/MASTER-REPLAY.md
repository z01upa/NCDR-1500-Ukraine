# Відтворення без OEM-образів

Linux x86-64, Python 3.12, GCC, Git, curl, patch, локальний вільний диск щонайменше 4 GiB. Базові сценарії використовують офіційний Debian tarball QEMU 11.1.4 з піном SHA-256. Використовуйте окремий том і лише власні тимчасові каталоги. Вихідні коди O19 та O20 мають бути окремими checkout на зазначених SHA; сценарії перевіряють їх. Скрипти компіляції читають загальнодоступні залежності через мережу. Виробниче ПЗ, ROM і носій не використовуються. Мінлива Debian-залежність може стати недоступною, тоді збережіть помилку, не видавайте її за успіх.

```sh
# R23=checkout bc5c6e368c446a980572bd31c7e8dd1705e39399; HERE=absolute path to this directory
# R19=checkout 26a78bd6ee778a40bc06dcc0321feec9a4462370; R20=checkout 4789125977a83f0e11e2693dffc0403a06fe910f
set -eu
umask 077
P="$R23/research/omega-native-open-blocker-001"
mkdir "$NEW_WORK" && cd "$NEW_WORK"
bash "$P/omega_absolute_020/platform/build-tmu-ab.sh" "$R19"
bash "$P/omega_absolute_021/platform/build-021.sh"
export LD_LIBRARY_PATH="$PWD/sysroot/usr/lib/x86_64-linux-gnu"
tools/bin/python -B "$HERE/replay_025.py" "$R23" "$PWD" "$R19" "$R20" > run1.json
tools/bin/python -B "$HERE/replay_025.py" "$R23" "$PWD" "$R19" "$R20" > run2.json
cmp run1.json run2.json
mkdir separate
tools/bin/python -B "$HERE/factorial_025.py" "$R23" "$PWD" "$R19" "$PWD/separate" > factorial.json
sha256sum run1.json run2.json factorial.json
```

`replay_025.py` reuses independently preserved authored assembly and frozen expected observations. `factorial_025.py` first configures a **fresh separate build tree**, with all three corrections already applied; it then relinks each remaining patch combination on that tree. OEM firmware and unknown board values are never inputs. Byte-for-byte comparison is for two runs using the **same** binaries, not for independently compiled ELF files (debug paths/build identifiers may differ). Measurements of elapsed build time are not a reproducibility criterion.
