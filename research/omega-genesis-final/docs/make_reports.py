"""Generate Ukrainian field/reference documents and a NO_GO assessment."""
from pathlib import Path
import json,sys
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from xml.sax.saxutils import escape

root=Path(sys.argv[1]);out=root/'delivery'
data=json.loads((root/'publish/CORPUS.json').read_text())
for name, style in (('Body','DejaVuSans'),('Bold','DejaVuSans-Bold')):
    pdfmetrics.registerFont(TTFont(name,f'/usr/share/fonts/truetype/dejavu/{style}.ttf'))
navy='#14243A'; grey='#546679'; blue='#166D83'; red='#984121'
P={k:ParagraphStyle(k,fontName=f,fontSize=s,leading=l,textColor=colors.HexColor(c),spaceAfter=a)
   for k,f,s,l,c,a in [('title','Bold',23,29,navy,13),('h','Bold',12,17,blue,6),('p','Body',10,15,navy,7),('sub','Bold',9,14,red,13),('table','Body',8,12,navy,0),('th','Bold',8,12,navy,0)]}
def pg(s,k='p'):return Paragraph(escape(s),P[k])
def sec(title,*sentences):return [pg(title,'h'),*[pg(s) for s in sentences],Spacer(1,6)]
def doc(file,title,subtitle,story):
    def frame(c,d):
        w,h=A4;c.setStrokeColor(colors.HexColor('#CBD8E6'));c.line(44,43,w-44,43)
        c.setFillColor(colors.HexColor(grey));c.setFont('Body',8)
        c.drawString(44,29,'OMEGA / Siemens NCDR 1500 / 16.12.2026')
        c.drawRightString(w-44,29,str(d.page))
    d=SimpleDocTemplate(str(out/file),pagesize=A4,leftMargin=44,rightMargin=44,topMargin=44,bottomMargin=55,title=title)
    d.build([pg(title,'title'),pg(subtitle,'sub'),*story],onFirstPage=frame,onLaterPages=frame)

def table(rows,widths):
    t=Table([[pg(str(x),'th' if i==0 else 'table') for x in row] for i,row in enumerate(rows)],colWidths=widths,repeatRows=1,hAlign='LEFT')
    t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#DDEEF3')),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#F2F6FA')]),('VALIGN',(0,0),(-1,-1),'MIDDLE'),('TOPPADDING',(0,0),(-1,-1),4),('BOTTOMPADDING',(0,0),(-1,-1),4)]))
    return t

doc('NCDR-FORMAT-SPECIFICATION.pdf','Формати NCDR 1500','ПІДТВЕРДЖЕНІ СПОСТЕРЕЖЕННЯ / НЕ СПЕЦИФІКАЦІЯ ГОТОВОГО WRITER',[
 *sec('Носій і метадані','У регіональних ISO ресурси карт розміщені в DB/. Виробничий CD_7190 також має карту EUZ, але містить компоненти оновлення і не є шаблоном для запису. Поля ABC і назва тому не доводять DBVersion. ISO з 2048-байтними секторами не зберігає повного фізичного опису диска.'),
 *sec('Дорожня мережа MP0','Відомий контейнер стиснених блоків. S4 описує підключення вузлів, S5 — ребра; незалежний читач перевіряє межі, індекси та узгодженість. Розширений запис із 8 підключеннями підтверджено в оригіналі; це не доказ правил повороту. Рівні координати не є тотожністю вузлів.'),
 *sec('Адреси RD / CTY / CT / CL / RT / RL / IOF / IL / S8','S8 має 11-байтні записи; початковий індекс звіряється з локальним S5. Адресний ординал треба звіряти з RD і IOF. Друге 32-бітне слово не можна задавати нулем або порядковим номером CTY. Воно змінюється навіть між записами одного ребра та адресного ординала. Штатне значення лишається невідомим.'),
 *sec('FEA, PDX, допоміжні ресурси','FEA містить багаторівневу розмітку комірок. У досліджених PDX ключ первинного кошика дорівнює мінімальному city key усередині нього; режим 2 може вміщати кілька міст. Вторинний просторовий індекс має іншу формулу й склад записів. Назви MG1–MG3, PTI/PTP і VOICE не доводять поведінку CID або голосу.'),
 *sec('Що не визначено','Правила S8, транспортні прапорці й ваги, усі залежні генератори, сумісність кандидатів з оригінальним провайдером, штатне відображення й голос. Вимірювання та код: каталог Navteq, матриця приймання і PR №3.')
])
rows=[['Диск','Образ, байти','Файлів','Клас']]
for item in data['discs']:
    rows.append([item['disc'],f"{item['bytes']:,}".replace(',',' '),item['files_count'],
                 'Карта + оновлення' if item['disc']=='CD_7190' else 'Регіональна карта'])
doc('KHARKIV-VALIDATION-REPORT.pdf','Приймання карти Харкова','NO_GO / 947b2d1b / ШТАТНИЙ ЗАПУСК НЕ ПІДТВЕРДЖЕНО',[
 *sec('Перевірені входи','Дев’ять ISO прочитано, чотири відновлено з повних багатотомних 7z. Для кожного є розмір, SHA-256 та каталог файлів. Побайтова перевірка образу не є підтвердженням розпізнавання на Siemens.'),
 table(rows,[88,120,62,204]),Spacer(1,13),
 *sec('Єдина редакція','947b2d1b: 109 611 логічних ребер, 111 138 фізичних записів S5, 98 блоків. Три лабораторні ресурси зафіксовано: MP0, CTY та неактивний ZONE.CFG. Не виконано 12 із 12 штатних критеріїв приймання ресурсів.'),
 *sec('Чому не допущено до запису','У кандидата немає жодного S8 і повного адресного ланцюга. Не підтверджені транспортні правила, DBVersion, точний DB CoLocation, штатний маршрут, CID і голос. Не створено ISO-кандидата: для нього бракує не лише тесту на пристрої, а й узгоджених картографічних ресурсів.'),
 *sec('Що перевіряти далі','Спершу підтвердити на справному штатному середовищі оригінальне відкриття, відомий пошук, закриття й повторне відкриття. Для програмної роботи першочергово встановити семантику другого слова S8 та відтворити адресний ланцюг на одному MP0.')
])
doc('INSTALLATION-UA.pdf','Стаціонарна перевірка','ЧИННИЙ СТАН: ЗАПИС ХАРКІВСЬКОГО CD НЕ ДОЗВОЛЕНО',[
 *sec('1. Умови допуску','Поточна редакція 947b2d1b не є образом для запису. Не перетворюйте MP0, ZIP або папку лабораторного кандидата на CD. Не використовуйте CD_7190 Update Europa для перевірки нового носія і не запускайте оновлення.'),
 *sec('2. Контроль оригіналу','Лише після окремого погодження, на припаркованому автомобілі: зафіксуйте модель пристрою і версію штатного ПЗ. Використайте відомо робочий регіональний оригінальний CD без функції оновлення. Перевірте, чи з’явилося меню карти, чи знаходиться відома на цьому диску вулиця і чи повторюється відкриття після штатного закриття. Запишіть фактичний результат кожного кроку.'),
 *sec('3. Якщо з’явиться допущений кандидат','Для кандидата потрібні затверджені SHA-256 образу та ревізія, всі необхідні ресурси, штатне програмне приймання і окремий дозвіл власника на фізичний запис. До того не витрачайте чисті CD. Фізична перевірка починається тільки на стоянці й не замінює незалежний аудит маршруту.'),
 *sec('4. Коли зупинитися','Зупиніться при запиті на оновлення, незнайомому повідомленні, помилці читання, відмові в пошуку або нестабільності пристрою. Не погоджуйтеся на оновлення й не змінюйте прошивку. Виконайте лише звичайний вихід зі штатного меню та поверніться до відомого робочого оригіналу. Не використовуйте неперевірену карту під час руху.')
])
