# Незалежне відтворення документальної перевірки OEM 027

**База: 612bca6181f3af04b43d6548c45cf0c4675837d2.** Обчислюються SHA-256 фактичних байтів, не URL. Документи не включено до репозиторію. Каталоги Opel отримано як файли. Посібник Renesas перевірено у доступному перегляді сторінок офіційного PDF, пряме завантаження тут повернуло HTTP 403: його байтового SHA не заявлено.

Виконати в окремому порожньому каталозі (curl, Poppler та sha256sum). Для кожного PDF p. 1 містить дату, p. 8 таблицю з рядками NCDR 1100 / UR4, NCDR 1500 / UR6, окремим рядком UV9 та його продовженням. На останній сторінці ідентифіковано видавця. Це два видання одного виробника, не два незалежні фізичні спостереження. У версії 2002 року попередня кампанія вже перевірила UR6 і телематику; це не зараховано як новий тест.

```sh
set -eu
for d in 2002-12-06 2003-06-26; do
  curl -fLsS "https://www.opel-team-niedersachsen.de/media/files/Astra-G-${d}.pdf" -o "${d}.pdf"
done
printf '%s\n' \
  'f745b0dd3aa6876f67d107adeab790d5a6de111dfbae42fbac070d42028c4006  2002-12-06.pdf' \
  '629d3606f62ff905d8a8d5ba82f62f8eb21d4d50b77de89b2307719352fffa85  2003-06-26.pdf' | sha256sum -c -
for d in 2002-12-06 2003-06-26; do
  pdftotext -layout -f 8 -l 8 "${d}.pdf" - | grep -A1 -E 'Radio NCDR 1100,|Radio NCDR 1500,|Farbdisplay mit Kartendarstellung|Graphic Info Display'
done
```

Для Renesas звірити [рис. 13.3 та абзац про ширини](https://www.renesas.com/en/document/mah/sh7751-group-sh7751r-group-users-manual-hardware#page=397), [BCR1](https://www.renesas.com/en/document/mah/sh7751-group-sh7751r-group-users-manual-hardware#page=405), [BCR2/BCR3](https://www.renesas.com/en/document/mah/sh7751-group-sh7751r-group-users-manual-hardware#page=411) та [§13 про MPX](https://www.renesas.com/en/document/mah/sh7751-group-sh7751r-group-users-manual-hardware#page=526). Номери в URL – фізичні сторінки PDF, а не друкована нумерація. Жодного регістра обладнання не читали або змінювали.

У корені репозиторію історичні п’ять квитанцій можна звірити з даними `OEM-HARDWARE-EVIDENCE-027.json` командою `git show 612bca6181f3af04b43d6548c45cf0c4675837d2:ШЛЯХ | sha256sum` для кожного з п’яти шляхів поля `inherited`. У поточному каталозі: `sha256sum -c SHA256-OEM-027.txt`.
