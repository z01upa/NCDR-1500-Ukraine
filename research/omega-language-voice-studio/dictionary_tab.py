"""Local LK841 comparison/editor. No firmware writer, network, or OEM upload."""
import json
from pathlib import Path
import os
from tempfile import NamedTemporaryFile
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from lk841_editor import load, transliterate
from cid_assets import read, digest

VARIANTS = ('uk','latin','short')
MAX_XML=131072

def checked_profile(doc, data, index, source):
    if (not isinstance(doc,dict) or set(doc)!= {'schema','index','source','rows'} or
        doc['schema']!='omega.lk841.author.v1' or doc['index']!=digest(index) or
        doc['source']!=digest(source) or not isinstance(doc['rows'],dict)):
        raise ValueError('Профіль належить іншій парі XML або має невідомий формат.')
    known={row.key:row.position for row in data.rows}
    for key,values in doc['rows'].items():
        if key not in known or not isinstance(values,dict) or not values or set(values)-set(VARIANTS):
            raise ValueError('Невідомий ключ або редакція у профілі.')
        for mode,text in values.items():
            if not isinstance(text,str) or not text.strip():
                raise ValueError('Порожнє значення профілю.')
            if mode=='latin' and any('\u0400'<=c<='\u052f' for c in text):
                raise ValueError('У латинці залишилася кирилична літера.')
            data.validate(known[key],text)
    return doc

def new_profile(index,source):
    return dict(schema='omega.lk841.author.v1',index=digest(index),source=digest(source),rows={})

def coverage(profile):
    return {v:sum(v in row for row in profile['rows'].values()) for v in VARIANTS}

def save_new(path,data):
    path=Path(path)
    # Atomic no-clobber publication; never overwrite source, a profile, or any existing file.
    with NamedTemporaryFile(dir=path.parent,prefix='.omega-stage-',delete=False) as tmp:
        name=tmp.name
        try:
            tmp.write(data);tmp.flush();os.fsync(tmp.fileno())
            os.link(name,path)
        finally:
            os.unlink(name)

class DictionaryTab:
    def __init__(self, app, parent):
        self.app=app;self.parent=parent
        self.index=self.source=self.data=self.profile=None
        self.filter=tk.StringVar();self.info=tk.StringVar(value='Відкрий локальні dict_index.xml та dict_en-gb.xml.')
        self.values={v:tk.StringVar() for v in VARIANTS};self.pos=None;self.dirty=False
        row=app.row(parent)
        for name, action in (
                ('Джерело LK841',self.open_source),('Відкрити профіль',self.open_profile),
                ('Зберегти копію',self.save_profile),('Експорт LAB XML',self.export)):
            app.button(row,name,action)
        s=app.row(parent);ttk.Label(s,text='Пошук').pack(side='left')
        ttk.Entry(s,textvariable=self.filter).pack(side='left',fill='x',expand=True,padx=5)
        table=ttk.Frame(parent);table.pack(fill='both',expand=True)
        self.tree=ttk.Treeview(table,columns=('id','source','uk','latin','short'),show='headings',height=11)
        for c,h,w in zip(self.tree['columns'],('ID','Англійська (локально)','Українська','Латинка','Скорочено'),(125,175,170,140,100)):
            self.tree.heading(c,text=h);self.tree.column(c,width=w,minwidth=50)
        bar=ttk.Scrollbar(table,command=self.tree.yview);self.tree.configure(yscrollcommand=bar.set)
        self.tree.pack(side='left',expand=True,fill='both');bar.pack(side='right',fill='y')
        self.tree.bind('<<TreeviewSelect>>',lambda _e:app.safe(self.choose))
        self.filter.trace_add('write',lambda *_:self.refresh())
        ed=ttk.Frame(parent); ed.pack(fill='x',pady=6);ed.columnconfigure(1,weight=1)
        self.source_line=tk.StringVar()
        for i,(name,var) in enumerate([('Оригінал',self.source_line),('Українська',self.values['uk']),
                                      ('Латинка',self.values['latin']),('Скорочено',self.values['short'])]):
            ttk.Label(ed,text=name).grid(row=i,column=0,sticky='w')
            ttk.Entry(ed,textvariable=var,state='readonly' if i==0 else 'normal').grid(row=i,column=1,sticky='ew',padx=5,pady=2)
        r=app.row(parent);app.button(r,'Латинка з української',self.suggest)
        app.button(r,'Застосувати рядок',self.apply);app.button(r,'Попередній перегляд',self.preview)
        ttk.Label(parent,textvariable=self.info,wraplength=720).pack(fill='x')

    def can_replace(self):
        return not self.dirty or messagebox.askyesno('Зміни не збережено','Відкинути незбережені зміни?')

    def open_source(self):
        if not self.can_replace():return
        i=filedialog.askopenfilename(title='Авторизований dict_index.xml',filetypes=[('XML','*.xml')])
        if not i:return
        e=filedialog.askopenfilename(title='Авторизований dict_en-gb.xml',filetypes=[('XML','*.xml')])
        if not e:return
        index,source=read(i,MAX_XML),read(e,MAX_XML)
        data=load(index,source)
        self.index,self.source,self.data=index,source,data
        self.install(new_profile(index,source))

    def install(self,profile):
        self.profile=profile;self.dirty=False;self.pos=None;self.source_line.set('')
        for var in self.values.values():var.set('')
        self.refresh()

    def open_profile(self):
        self.require()
        if not self.can_replace():return
        path=filedialog.askopenfilename(filetypes=[('Переклад OMEGA','*.json')])
        if path:self.install(checked_profile(json.loads(read(path,3_000_000)),self.data,self.index,self.source))

    def require(self):
        if self.data is None:raise ValueError('Спершу відкрий локальну пару XML.')

    def refresh(self):
        selection=self.tree.selection();old=selection[0] if selection else None
        self.tree.delete(*self.tree.get_children())
        if self.data is None:return
        needle=self.filter.get().strip().casefold()
        for row in self.data.rows:
            saved=self.profile['rows'].get(row.key,{})
            fields=(row.key,row.source,*(saved.get(v,'') for v in VARIANTS))
            if not needle or any(needle in x.casefold() for x in (*fields,str(row.position))):
                self.tree.insert('','end',iid=str(row.position),values=fields)
        if old and self.tree.exists(old):self.tree.selection_set(old)
        stats=coverage(self.profile)
        self.info.set('LAB · '+ ' / '.join(f'{mode}: {stats[mode]}/{len(self.data.rows)}' for mode in VARIANTS))

    def choose(self):
        chosen=self.tree.selection()
        if not chosen or self.pos==int(chosen[0]):return
        self.pos=int(chosen[0]);row=self.data.rows[self.pos];self.source_line.set(row.source)
        for variant,var in self.values.items():var.set(self.profile['rows'].get(row.key,{}).get(variant,''))

    def expect_row(self):
        if self.pos is None:raise ValueError('Спершу вибери рядок.')

    def suggest(self):
        self.expect_row();self.values['latin'].set(transliterate(self.values['uk'].get()))

    def preview(self):
        self.expect_row()
        from cid_font_coverage import measure
        def size(v):
            m=measure(self.values[v].get(),font=self.app.font_doc)
            return str(m['width_px_lower_bound'])+' пікс. мін.'
        text='\n\n'.join(f'{v} ({size(v)}):\n'+self.values[v].get().replace('[br:]','\n') for v in VARIANTS)
        messagebox.showinfo('Попередній перегляд тексту, не CID',text)

    def apply(self):
        self.expect_row()
        data={v:w.get() for v,w in self.values.items() if w.get().strip()}
        updated=dict(self.profile['rows']);key=self.data.rows[self.pos].key
        if data:updated[key]=data
        else:updated.pop(key,None)
        self.profile=checked_profile(dict(self.profile,rows=updated),self.data,self.index,self.source)
        self.dirty=True;self.refresh()

    def save_profile(self):
        self.require()
        p=filedialog.asksaveasfilename(defaultextension='.json',filetypes=[('Переклад OMEGA','*.json')])
        if p:
            if Path(p).suffix.lower()!='.json':raise ValueError('Потрібна назва .json.')
            save_new(p,(json.dumps(self.profile,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode())
            self.dirty=False

    def export(self):
        self.require()
        if any(n!=len(self.data.rows) for n in coverage(self.profile).values()):
            raise ValueError('Для повного експорту всі три варіанти мають охопити всі позиції.')
        if not messagebox.askyesno('Локальний LAB XML','Експорт лише для лабораторної перевірки. Це не прошивка. Продовжити?'):
            return
        directory=filedialog.askdirectory()
        if not directory:return
        target=Path(directory)/'OMEGA-LK841-LAB'
        target.mkdir(mode=0o700)
        try:
            for variant in VARIANTS:
                values={k:r[variant] for k,r in self.profile['rows'].items()}
                save_new(target/f'{variant}.LAB.xml',self.data.export(values))
        except Exception:
            for variant in VARIANTS:(target/f'{variant}.LAB.xml').unlink(missing_ok=True)
            target.rmdir();raise
