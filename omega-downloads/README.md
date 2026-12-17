# OMEGA ARMAGEDDON: лабораторні архіви

**NO_GO. Це не навігаційний диск і не реліз для Siemens NCDR 1500.** Тут лише авторські інструменти, тести, агреговані результати й інкрементальні Git bundle. Навігаційних ISO, оригінальних ресурсів та приватних індексів немає.

| Етап | Завантаження |
|---|---|
| Вихідний код ARMAGEDDON | [MAP-FACTORY-ARMAGEDDON-LAB-SOURCE.zip](./MAP-FACTORY-ARMAGEDDON-LAB-SOURCE.zip) |
| Інструменти ARMAGEDDON та автономний валідатор v2 | [MAP-FACTORY-ARMAGEDDON-LAB-TOOLS.zip](./MAP-FACTORY-ARMAGEDDON-LAB-TOOLS.zip) |
| Збірка за адміністративною межею | [MAP-FACTORY-DEC17-LAB-DELTA.zip](./MAP-FACTORY-DEC17-LAB-DELTA.zip) |
| Підтримка складних вузлів S4 | [OMEGA-LONG-S4-LAB-DELTA.zip](./OMEGA-LONG-S4-LAB-DELTA.zip) |
| Вузли з однаковими координатами | [OMEGA-COINCIDENT-LAB-DELTA.zip](./OMEGA-COINCIDENT-LAB-DELTA.zip) |
| Спільна перевірка S8, IOF і IL | [OMEGA-S8-IOF-IL-LAB-DELTA.zip](./OMEGA-S8-IOF-IL-LAB-DELTA.zip) |
| Аудит залишкових ребер і транспортні контроли | [OMEGA-RESIDUAL-CONTROLS-LAB-DELTA.zip](./OMEGA-RESIDUAL-CONTROLS-LAB-DELTA.zip) |

На сторінці ZIP натисніть **Download raw file**. [Контрольні суми SHA-256](./SHA256SUMS).

Кожний інкрементальний bundle потребує базового коміту зі свого заголовка; перевірте його командою `git bundle verify` у наявному checkout. Робочі зміни проєкту інтегруються через [PR №3](https://github.com/z01upa/NCDR-1500-Ukraine/pull/3), не через гілку завантажень.

- [OMEGA-ADDRESS-CRITICAL-LAB-DELTA.zip](OMEGA-ADDRESS-CRITICAL-LAB-DELTA.zip) — перевірки S8 / IOF / IL, код, тести та інкрементальний Git bundle (PR №3: `f9f59465`). NO_GO.

- [OMEGA-ADDRESS-BREAKTHROUGH-LAB-DELTA.zip](OMEGA-ADDRESS-BREAKTHROUGH-LAB-DELTA.zip) — Address Factory, явний IOF/IL, історичні контрольні випадки, 103 тести та інкрементальний Git bundle (PR №3: `9f49a63e`). NO_GO.

- [OMEGA-FINAL-INTEGRATION-LAB-DELTA.zip](OMEGA-FINAL-INTEGRATION-LAB-DELTA.zip) — міська лабораторна FEA, CTY/PDX, метричні й транспортні перевірки, аналізатор стаціонарних записів, 121 тест і Git bundle (PR №3: `a9c97056`). NO_GO.

- [OMEGA-CITY-UNIFICATION-LAB-DELTA.zip](OMEGA-CITY-UNIFICATION-LAB-DELTA.zip) — єдина відокремлена MP0/FEA/CTY/PDX редакція, 140 тестів, квитанції, код і Git bundle (PR №3: `701a5dcd`). NO_GO.

- [OMEGA-TOTAL-UNIFICATION-9-LAB-DELTA.zip](OMEGA-TOTAL-UNIFICATION-9-LAB-DELTA.zip) — двічі скомпільована єдина 9/12 лабораторна транзакція, 149 тестів, квитанції та Git bundle (PR №3: `835a1f62`). NO_GO.

- [OMEGA-ABSOLUTE-FUNCTIONAL-LAB-DELTA.zip](OMEGA-ABSOLUTE-FUNCTIONAL-LAB-DELTA.zip) — незалежні контроли Aalbeke / Delft, звірка ZONE, 162 тести та Git bundle (PR №3: `f7af0918`). NO_GO.

- [OMEGA-EVIDENCE-ACQUISITION-LAB-DELTA.zip](OMEGA-EVIDENCE-ACQUISITION-LAB-DELTA.zip) — історичні контроли Delft, незалежна зворотна звірка FEA, первинні посилання та Git bundle (PR №3: `de4c3824`). NO_GO.
