# Відтворення історичної бази OMEGA 021

База кампанії: `4789125977a83f0e11e2693dffc0403a06fe910f`.
Використовуйте окремі чисті checkout і власні законні приватні зразки,
а не змішані версії чи замінники оригіналів. Нічого тут не створює ISO.

```sh
bash replay-1480-021.sh REPO019 REPO018 REPO017 REPO016 REPO015 REPO014 REPO013 \
  REPO012 REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 \
  DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR
```

Використано Python 3.12, PyPcode 3.3.3, PyOsmium 4.2.0, freetype-py 2.5.1.
Приватні матеріали готуються за [GENESIS 001](../../genesis_001/REPLAY.uk.md)
та [OMEGA 006](../../omega_absolute_006/ROM-REFERENCE.uk.md); попередні
команди наведені в [OMEGA 019](../../omega_absolute_019/REPRODUCE.uk.md).
[Суворий H26](../../omega_absolute_014/REPRODUCE.uk.md#суворий-h26) перевіряють
окремо за каталогом усіх 42 файлів. Сухий тест компілятора не переміщує
жоден штатний GATE.

Контроль v1.1:
```sh
PYTHONHASHSEED=731 python -B REPO020/research/omega-native-open-blocker-001/omega_absolute_020/integration/replay_switchback_020.py \
  --base19 REPO019 --base18 REPO018 --base17 REPO017 --base16 REPO016
```

Незалежний маршрутний контроль (дерева точних ревізій `r16`–`r20` у `HIST`
для відповідних попередніх кампаній, з назвами, які очікує replay):
```sh
PYTHONHASHSEED=701 python -B navigation/replay_navigation_021.py REPO020 HIST \
  | cmp - navigation/ROUTE-021.json
```

Масштабований інтеграційний та старий конвеєри:
[команди чистих збірок і fault replay](../integration/MAP-FACTORY-v1.2-LAB.uk.md).
