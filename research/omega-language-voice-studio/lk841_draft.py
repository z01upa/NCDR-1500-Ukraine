"""Prepare a LOCAL machine draft from exact LK841 source and a pinned Argos model directory.

Do not upload dictionaries or generated derivatives. Does not download anything.
A machine draft does not certify semantic accuracy, native widths or installation.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
from xml.etree import ElementTree as ET

from lk841_editor import load, transliterate, format_tokens, _TOKEN
from dictionary_tab import checked_profile, new_profile, save_new

GB='36541f3c741e17d382c8c266630c982c33baffb26453122c444cae302278c54f'
INDEX='34933a6e0f894f657bd833ec83f536fb9f830dcedb8f068a3c4363ad1ae5c366'
UK_LETTERS=re.compile(r'[А-Яа-яҐґЄєІіЇї]')
IDENTIFIER=re.compile(r'[A-Z][A-Z0-9_.+\-]{0,7}')
COMMON={
'OK':'OK','On':'Увімк.','Off':'Вимк.','Yes':'Так','No':'Ні','Cancel':'Скасувати','Abort':'Перервати',
'FM':'FM','AM':'AM','CD':'CD','GPS':'GPS','TMC':'TMC','SIM':'SIM','PIN':'PIN','PUK':'PUK',
'Menu':'Меню','Settings':'Налаштування','Language':'Мова','English':'Англійська','Deutsch':'Німецька',
'Navigation':'Навігація','Radio':'Радіо','Telephone':'Телефон','Phone':'Телефон','Voice':'Голос',
'Map':'Карта','Scale':'Масштаб','Address':'Адреса','City':'Місто','Street':'Вулиця','Intersection':'Перехрестя',
'Next':'Далі','Back':'Назад','Start':'Почати','Stop':'Зупинити','Save':'Зберегти','Store':'Зберегти',
'(continued)':'(продовження)','Memory':'Пам’ять','General':'Загальні','Display':'Дисплей','Distance':'Відстань','Time':'Час',
'Slow':'Повільно','Fast':'Швидко','Choose':'Вибрати','Select':'Вибрати','List':'Список',
'Up':'Угору','Down':'Униз','Update':'Оновити','Delete':'Видалити','Enable':'Увімкнути',
'Disable':'Вимкнути','Default':'Типові','Error':'Помилка','Warning':'Попередження','Attention':'Увага',
'Please wait!':'Зачекайте!','Please wait':'Зачекайте','Turn right':'Поверніть праворуч','Turn left':'Поверніть ліворуч',
'km':'км','km/h':'км/год','sec.':'с','km.':'км','miles':'милі',
}

SHORT={
'Попередній перегляд маршруту':'Перегляд маршруту',
'Надавати перевагу автомагістралям':'Перевага автомагістралям',
'Виберіть пункт призначення':'Виберіть ціль',
'Останній пункт призначення':'Остання ціль',
'Пункт призначення':'Ціль',
'Збережені пункти призначення':'Збережені цілі',
'Нещодавні пункти призначення':'Недавні цілі',
'Налаштування голосових підказок':'Голосові налаштування',
'Відомості про навігацію':'Дані навігації',
'Навігаційна система недоступна.':'Навігація недоступна.',
'Навігаційний супровід вимкнено':'Супровід вимкнено',
'Розрахунок маршруту':'Розрахунок',
'Ви прибули до пункту призначення':'Ви прибули',
'Відомості про систему':'Дані системи',
'Помилка читання CD. Перевірте диск!':'Помилка читання. Перевірте CD!',
}

def split(text):
    chunks=[];p=0
    for m in _TOKEN.finditer(text):
        chunks.extend(((False,text[p:m.start()]),(True,m.group())))
        p=m.end()
    chunks.append((False,text[p:]))
    return chunks

def key_parts(data):
    return sorted({v.strip() for row in data.rows for protected,v in split(row.source)
                   if not protected and v.strip() and v.strip() not in COMMON
                   and re.search('[a-zA-Z]',v) and not IDENTIFIER.fullmatch(v.strip())})

def machine(parts, directory):
    if not parts:return {}
    import ctranslate2
    import sentencepiece
    model=Path(directory)
    p=sentencepiece.SentencePieceProcessor(model_file=str(model/'sentencepiece.model'))
    t=ctranslate2.Translator(str(model/'model'),intra_threads=2,inter_threads=4)
    result={}
    for i in range(0,len(parts),96):
        rows=parts[i:i+96]
        hypotheses=t.translate_batch([p.encode(v,out_type=str) for v in rows],beam_size=4,max_batch_size=16,max_decoding_length=160)
        result.update((v,p.decode(h.hypotheses[0]).strip()) for v,h in zip(rows,hypotheses,strict=True))
    return result

def draft(data,index,source,inferred,manual=None):
    manual={} if manual is None else manual
    profile=new_profile(index,source); report={}; mode={}
    for row in data.rows:
        def local(piece):
            key=piece.strip()
            if key in COMMON: val=COMMON[key]
            elif key and key in inferred: val=inferred[key]
            else:return piece
            if not val or format_tokens(val) or re.search(r'[\u0370-\u03ff\u0590-\u0fff\u3040-\u9fff]',val):
                return piece
            return piece[:len(piece)-len(piece.lstrip())]+val+piece[len(piece.rstrip()):]
        uk=manual.get(row.position)
        state='manual' if uk is not None else 'machine'
        if uk is None:
            uk=''.join(fr if protected else local(fr) for protected,fr in split(row.source))
            if uk==row.source:
                state='unchanged_technical' if not key_parts_for_row(row) else 'unresolved_english'
        data.validate(row.position,uk)
        lat=transliterate(uk); short=SHORT.get(uk,uk)
        variants=dict(uk=uk,latin=lat,short=short)
        for val in variants.values():data.validate(row.position,val)
        profile['rows'][row.key]=variants
        report[row.key]=state
        mode[row.key]=dict(shortened=short!=uk,source_retained=uk==row.source,contains_cyrillic=bool(UK_LETTERS.search(uk)))
    checked_profile(profile,data,index,source)
    return profile,report,mode

def key_parts_for_row(row):
    return [s for protected,s in split(row.source) if not protected and re.search('[A-Za-z]',s)
            and not IDENTIFIER.fullmatch(s.strip()) and s.strip() not in COMMON]

def independent(data,index,source,profile,folder):
    folder.mkdir(mode=0o700)
    idx=ET.fromstring(index)
    keys=[el.text for el in idx]
    assert keys==[r.key for r in data.rows]
    baseline=ET.fromstring(source)
    manifest={}
    for edition in ('uk','latin','short'):
        translations={k:profile['rows'][k][edition] for k in keys}
        output=data.export(translations)
        reread=ET.fromstring(output)
        assert (reread.tag,reread.attrib,len(reread))==(baseline.tag,baseline.attrib,len(baseline))
        assert [(e.tag,e.attrib,e.tail) for e in reread]==[(e.tag,e.attrib,e.tail) for e in baseline]
        assert [e.text for e in reread]==[translations[k] for k in keys]
        assert all(format_tokens(a.text)==format_tokens(b.text) for a,b in zip(baseline,reread,strict=True))
        name=f'{edition}.LAB.xml'
        save_new(folder/name,output)
        manifest[name]=hashlib.sha256(output).hexdigest()
    return manifest

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('xml_folder',type=Path)
    p.add_argument('model_directory',type=Path)
    p.add_argument('output',type=Path)
    a=p.parse_args()
    index=(a.xml_folder/'dict_index.xml').read_bytes();source=(a.xml_folder/'dict_en-gb.xml').read_bytes()
    data=load(index,source)
    if data.source_sha256!=GB or data.index_sha256!=INDEX:
        p.error('This tool only supports the exact pinned LK841 index and English GB dictionary')
    profile,status,counts=draft(data,index,source,machine(key_parts(data),a.model_directory))
    receipts=independent(data,index,source,profile,a.output)
    for name,obj in [('PROFILE.LAB.json',profile),('TRACE.LAB.json',dict(status=status,flags=counts,checksums=receipts))]:
        save_new(a.output/name,(json.dumps(obj,ensure_ascii=False,indent=2)+'\n').encode())
