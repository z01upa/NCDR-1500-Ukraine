# Лабораторна транзакція MAP FACTORY / 947b

1. Потрібен лабораторний ZIP кандидата **KHARKIV‑947b‑SINGLE‑REVISION‑NON‑DRIVABLE**. Розпакуйте в окремій робочій папці. У новій папці джерела залиште тільки `Map.NON_DRIVABLE.mp0lab`, `CTY.lab`, `ZONE.CFG.disabled` та три квитанції з `baseline-947b-receipts/`: `SINGLE_REVISION.json`, `BOUND.json`, `TOPOLOGY.json`. Не перейменовуйте неактивний ZONE.CFG. Не додавайте інші ресурси.
2. Помістіть каталог `omega-final-execution` у `evidence/` портативного MAP FACTORY і застосуйте `integration/factory-entry.patch` до його `factory.sh`. Варіант без патча: замініть `./factory.sh lab-final-execution` у командах нижче на `python3.12 evidence/omega-final-execution/integration/gate.py`.
3. Виконайте:

```sh
export PYTHON=python3.12
./factory.sh lab-final-execution stage PATH_TO_SIX_FILES /your/work/Kharkiv.LAB_ONLY
./factory.sh lab-final-execution verify /your/work/Kharkiv.LAB_ONLY
./factory.sh lab-final-execution release /your/work/Kharkiv.LAB_ONLY
```

Очікується: `stage=0`, `verify=0`, `release=3` і `NO_GO`. Будь-яка підміна байтів, зайвий файл або ціль, що вже існує, відхиляються. Публікація папки використовує виключну атомарну операцію: реалізацію Linux перевірено, гілку macOS не запускали. Команда не створює ISO, не монтує та не записує носії.

## До будь-якого приймання на пристрої

Спочатку лише зі справним оригінальним регіональним CD, без компонентів оновлення: зафіксувати модель і версію пристрою, відкриття, штатний пошук відомої адреси, закриття і повторне відкриття. Робити стаціонарно за окремого погодження. UI може підтвердити відкриття і пошук, але не доводить внутрішні DBVersion та ідентичність провайдера без штатного журналу. Перевірник `native/lifecycle.py` призначений для звірки вже отриманих журналів, нічого не запускає і не виставляє GO. CD_7190 не застосовувати як базу для цієї проби. Не записувати експериментальну карту й не використовувати її під час руху.
