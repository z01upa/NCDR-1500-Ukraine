# Транзакційне приймання компонентів O26

Нове сховище зберігає й перечитує **фактичні байти**. Воно відділяє опубліковані матеріали від приватних компонентів карти. Для карт працює попередній форматний компілятор і незалежний розбір S0/S4/S5, пошукового дерева та FEA. Запис нового активного видання і підвищення статусу приймання — різні речі: навіть перевірені поля не можуть надати штатний або фізичний дозвіл. Повного MP0, FEA чи S8 у двох нових контрольних збірках немає.

Для відтворення потрібні приватний H26 SQLite O25 (SHA-256 `328b7370fed3a72b881ce81b99c2b1d6b0c9c966bd3e91a843f1f404dd80cdb2`), **незмінна** копія попереднього коміту `b27d33a686edad8e7ce63d74c699a480a9f6f0ba`, Linux, стандартний Python 3.11+ із SQLite blobopen. Репозиторії можуть бути в різних теках. Не створюйте матеріали випробувань у Git. Приклад у Bash, `NEW` позначає теку з цим скриптом:

```bash
set -eu
: "${OLD:?checkout b27d33a}" "${NEW:?тека нового acceptance_store.py}" "${GEO:?exact H26 sqlite}" "${W:?порожня робоча тека}"
mkdir -p "$W"
export OMEGA_BASE="$OLD" OMEGA026_BASE="$OLD" PYTHONDONTWRITEBYTECODE=1
C="$OLD/research/omega-native-open-blocker-001"; O="$C/omega_absolute_026"
H="$O/master/format_factory_026.py"; A="$NEW/acceptance_store.py"; DB="$W/acceptance.sqlite"
python -B "$A" "$DB" init
for v in 025 026; do python -B "$A" "$DB" ingest-evidence "$v" "$C/omega_absolute_$v"; done
python -B "$NEW/scope_report.py" "$DB" > "$W/regions.json"
cmp "$W/regions.json" "$NEW/REGIONAL-CONVERGENCE-026.json"
for n in a b c d; do
    case "$n" in a|b) way=89503763;; c|d) way=23297170;; esac
    python -B "$H" compile "$GEO" "$W/$n.NON_DRIVABLE" --way "$way" > "$W/$n.json"
done
python -B "$NEW/qualify_map_store.py" "$OLD" "$GEO" "$W/"{a,b,c,d}.NON_DRIVABLE > "$W/actual.json"
cmp "$W/actual.json" "$NEW/H26-STORE-TRANSACTIONS-026.json"
python -B "$NEW/qualify_store.py" "$C" > "$W/reference.json"
cmp "$W/reference.json" "$NEW/STORE-TRANSACTIONS-026.json"
PIN=bc4bfdcf795e7e8c6fbf11204a28cf041819f747b7b2b52c465bfcd18f8f6fca
python -B "$A" "$DB" ingest-edition "$OLD" "$GEO" "$W/c.NON_DRIVABLE" "$PIN"
python -B "$A" "$DB" verify --slot detached-format-components/h26 --o26-root "$O"
python -B "$A" "$DB" read-slice detached-format-components/h26 "$PIN" "$O" fields.NON_DRIVABLE/S5.fields 208 8
if python -B "$A" "$DB" release-guard --claim physical; then exit 1; else test "$?" -eq 3; fi
```

Новий фізичний ключ видання перевіряється окремим пінованим контролем, усі оголошені файли й межі знову читаються через штатний для **лабораторії** провайдер. Після цього в SQLite фіксуються потокові об’єкти SHA-256, перелік файлів і активна версія. Якщо запис перервано, незавершені зміни відкидаються. Після запису нової версії попередня лишається доступною. Операція read-slice потребує зовнішнього SHA активної редакції, робить повний контроль читання й не дозволяє вийти за EOF.

**Реальна перевірка:** для двох окремих OSM ways архівного H26 отримано по дві фізично ідентичні теки. В обох виданнях 13 членів плюс маніфест, 18/27 фізичних слотів і 2/5 графічних клітин. П’ять ідентичних членів між поколіннями зберігаються без дублювання. Паралельний читач бачить початкову версію, коли інша транзакція ще не завершена; SIGKILL після шести незавершених записів і помилка SQLite SQLITE_FULL не змінюють прийняту версію. Бюджет сторінок обмежували на рівні SQLite, а не заповнювали фізичний диск; це не перевірка фізичного знеструмлення. Повторний запуск прийняв нову версію. Пошкоджене поле S5 того самого розміру, підміну редакції, читання поза межею та застарілий пін відхилено.

«Регіони» в окремому звіті — **зіставлені опубліковані квитанції** попередньої роботи, не новий повтор усіх п’яти регіональних збірок у цьому запуску. Об’єднаний профіль є добіркою міських вікон, а не міжміським коридором. Геодані © OpenStreetMap contributors, ODbL 1.0.
