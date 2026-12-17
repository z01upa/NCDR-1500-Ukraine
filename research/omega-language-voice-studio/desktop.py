"""Tk desktop front end for the real local OMEGA resource tools, not device firmware."""
import json
from pathlib import Path
import queue
import threading
import tkinter as tk
from tkinter import ttk, filedialog as fd, messagebox as mb, colorchooser
from tempfile import TemporaryDirectory

from cid_assets import (author_font,set_pixel,export_bdf,dumps,loads,palette_default,palette_set,
                        logo_prepare,read,write,UA,LETTERS)
from workbench import font,play
from voice_tools import base,validate,edit,render,stock_structure,normalize,ffdecode
from studio import kind
from dictionary_tab import DictionaryTab,save_new
from cid_font_coverage import bilingual_font
from studio_profile import pack,unpack

class Studio(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title('OMEGA Studio 3.0 · LAB NO_GO')
        self.geometry('1040x730')
        self.font_doc=bilingual_font()
        self.pal=palette_default()
        self.script=base()
        self.events=queue.Queue()
        self.working=False; self.image=None
        self.status=tk.StringVar(value='Офлайн. Не під’єднує і не змінює CID або магнітолу.')
        tabs=ttk.Notebook(self);tabs.pack(fill='both',expand=True,padx=12,pady=12)
        f=ttk.Frame(tabs,padding=12);t=ttk.Frame(tabs,padding=12);v=ttk.Frame(tabs,padding=12)
        tabs.add(f,text='Шрифт');tabs.add(t,text='Теми й заставка');tabs.add(v,text='Голос')
        d=ttk.Frame(tabs,padding=12);tabs.insert(0,d,text='Словник LK841')
        self.dictionary=DictionaryTab(self,d)
        self.font_tab(f);self.palette_tab(t);self.voice_tab(v)
        tabs.select(d)
        m=tk.Menu(self);p=tk.Menu(m,tearoff=False);m.add_cascade(label='Проєкт',menu=p)
        p.add_command(label='Зберегти резервну копію…',command=lambda:self.safe(self.save_project))
        p.add_command(label='Відкрити резервну копію…',command=lambda:self.safe(self.open_project))
        self.config(menu=m)
        self.protocol('WM_DELETE_WINDOW',lambda:self.destroy() if self.dictionary.can_replace() else None)
        ttk.Label(self,textvariable=self.status,wraplength=680).pack(fill='x',padx=12,pady=8)
        self.after(80,self.poll)
    def poll(self):
        while True:
            try:ok,payload=self.events.get_nowait()
            except queue.Empty:break
            self.working=False
            self.status.set(str(payload))
            if not ok:mb.showerror('OMEGA LAB',str(payload))
        self.after(80,self.poll)
    def safe(self,action):
        try:action()
        except Exception as e:mb.showerror('OMEGA LAB',str(e))
    def run_io(self,action):
        if self.working:self.status.set('Операція вже виконується.');return
        self.working=True;self.status.set('Локальна обробка…')
        def job():
            try:self.events.put((True,action()))
            except Exception as e:self.events.put((False,str(e)))
        threading.Thread(target=job,daemon=True).start()
    def row(self,screen):
        r=ttk.Frame(screen);r.pack(fill='x',pady=5);return r
    def button(self,r,name,f):
        ttk.Button(r,text=name,command=lambda:self.safe(f)).pack(side='left',padx=3)
    def font_tab(self,f):
        r=self.row(f);self.letter=tk.StringVar(value='Ї')
        q=ttk.Combobox(r,width=6,state='readonly',values=list(LETTERS+LETTERS.lower()),textvariable=self.letter)
        q.pack(side='left');q.bind('<<ComboboxSelected>>',lambda _e:self.paint_glyph())
        self.button(r,'Відкрити JSON / BDF',self.load_font);self.button(r,'Експорт JSON',self.save_font)
        self.button(r,'Експорт BDF',self.save_bdf)
        self.gridview=tk.Canvas(f,width=200,height=360,background='#18282e',highlightthickness=0)
        self.gridview.pack(pady=12);self.gridview.bind('<Button-1>',lambda e:self.safe(lambda:self.flip(e)))
        ttk.Label(f,text='Клік змінює піксель української літери. Інші гліфи не редагуються.\n5×9 — авторський лабораторний шрифт, не формат CID.').pack()
        self.paint_glyph()
    def paint_glyph(self):
        self.gridview.delete('all');rows=self.font_doc['glyphs'].get(self.letter.get(),[0]*9)
        for y,bits in enumerate(rows):
            for x in range(5):
                self.gridview.create_rectangle(x*40,y*40,(x+1)*40,(y+1)*40,
                        fill='#baecce' if bits&(16>>x) else '#1e363c',outline='#425d63')
    def flip(self,e):
        x,y=e.x//40,e.y//40;c=self.letter.get()
        if not (0<=x<5 and 0<=y<9):return
        self.font_doc=set_pixel(self.font_doc,c,x,y,not bool(self.font_doc['glyphs'][c][y]&(16>>x)))
        self.paint_glyph()
    def load_font(self):
        p=fd.askopenfilename(filetypes=[('Лабораторний JSON або BDF','*.json *.bdf')])
        if p:
            from cid_assets import validate_font
            self.font_doc=validate_font(font(p),full=True);self.paint_glyph()
    def save_font(self):
        p=fd.asksaveasfilename(defaultextension='.json')
        if p:write(p,dumps(self.font_doc),'.json')
    def save_bdf(self):
        p=fd.asksaveasfilename(defaultextension='.bdf')
        if p:write(p,export_bdf(self.font_doc),'.bdf')
    def palette_tab(self,f):
        self.mode=tk.StringVar(value='day');self.role=tk.StringVar(value='background')
        r=self.row(f)
        ttk.Combobox(r,state='readonly',values=['day','night'],textvariable=self.mode,width=8).pack(side='left')
        ttk.Combobox(r,state='readonly',values=['background','foreground','warning','frame','accent'],textvariable=self.role,width=13).pack(side='left')
        self.button(r,'Змінити колір',self.pick_color)
        self.button(r,'Оновити зразок',self.paint_theme)
        self.button(r,'Експорт палітри',self.save_palette)
        self.theme_sample=tk.Label(f,text='Бортовий комп’ютер\nПеревірте рівень оливи',padx=20,pady=20)
        self.theme_sample.pack(pady=14)
        r=self.row(f);self.button(r,'Завантажити власну PNG 166×166',self.load_logo)
        self.button(r,'Зберегти індексовану PNG',self.save_logo)
        self.logo=None;self.logo_view=ttk.Label(f,text='Заставку не вибрано');self.logo_view.pack(pady=12)
        self.paint_theme()
    def paint_theme(self):
        m=self.pal[self.mode.get()];self.theme_sample.configure(bg=m['background'],fg=m['warning'],
            highlightbackground=m['frame'],highlightthickness=2)
    def pick_color(self):
        m=self.mode.get();r=self.role.get()
        _,c=colorchooser.askcolor(self.pal[m][r],parent=self)
        if c:self.pal=palette_set(self.pal,m,r,c);self.paint_theme()
    def save_palette(self):
        p=fd.asksaveasfilename(defaultextension='.json')
        if p:write(p,dumps(self.pal),'.json')
    def load_logo(self):
        p=fd.askopenfilename(filetypes=[('PNG','*.png')])
        if not p or not mb.askyesno('Права','Маєш право використовувати це зображення?'):return
        b,n=logo_prepare(read(p,1_000_000))
        import base64
        self.image=tk.PhotoImage(data=base64.b64encode(b))
        self.logo_view.configure(image=self.image,text='');self.logo=b
        self.status.set(f'Лабораторна заставка: {n} кольорів.')
    def save_logo(self):
        if self.logo is None:raise ValueError('Спершу завантаж власну заставку')
        p=fd.asksaveasfilename(defaultextension='.png')
        if p:write(p,self.logo,'.png')
    def voice_tab(self,f):
        self.audio=None
        r=self.row(f)
        self.button(r,'Відкрити WAV / MP3',self.load_audio);self.button(r,'Прослухати',self.listen)
        self.button(r,'Нормалізувати в WAV',self.save_wave)
        self.button(r,'Метадані DAT/LANGDATA',self.inspect_stock)
        r=self.row(f)
        self.key=tk.StringVar(value='roundabout_2')
        b=ttk.Combobox(r,textvariable=self.key,values=list(validate(self.script)),state='readonly',width=28)
        b.pack(side='left');b.bind('<<ComboboxSelected>>',lambda _e:self.phrase.set(validate(self.script)[self.key.get()]))
        self.phrase=tk.StringVar(value=validate(self.script)[self.key.get()])
        ttk.Entry(f,textvariable=self.phrase).pack(fill='x',pady=8)
        r=self.row(f)
        self.button(r,'Зберегти нову версію сценарію',self.save_script)
        self.button(r,'Відкрити сценарій',self.open_script)
        self.button(r,'Синтезувати фразу',self.render_one)
        self.button(r,'Синтезувати всі 84',lambda:self.render_one(True))
        ttk.Label(f,text='Лише локальний eSpeak NG, якщо встановлено. Повний набір: workbench.py voice-render.\nСирі DAT не відтворюються: встановлено межі слотів, а не кодек.').pack()
    def load_audio(self):
        p=fd.askopenfilename(filetypes=[('WAV або MP3','*.wav *.mp3')])
        if p:
            raw=read(p,4_000_000);self.status.set('Файл прийнято: '+kind(raw));self.audio=raw
    def listen(self):
        if self.audio is None:raise ValueError('Спершу відкрий WAV/MP3')
        raw=self.audio;self.run_io(lambda: ('Локальне прослуховування завершено.',play(raw))[0])
    def save_wave(self):
        if self.audio is None:raise ValueError('Спершу відкрий WAV/MP3')
        p=fd.asksaveasfilename(defaultextension='.wav')
        if p:
            raw=self.audio
            def action():
                b,_=normalize(ffdecode(raw));write(p,b,'.wav');return 'Локальний WAV збережено.'
            self.run_io(action)
    def inspect_stock(self):
        p=fd.askopenfilename()
        if p:
            m=stock_structure(read(p,2_000_000))
            mb.showinfo('Лише структура',f"{m['format']} · {len(m['lengths_bytes'])} слотів. Кодек невідомий.")
    def save_script(self):
        amended=edit(self.script,self.key.get(),self.phrase.get())
        p=fd.asksaveasfilename(defaultextension='.json')
        if p:write(p,dumps(amended),'.json');self.script=amended
    def open_script(self):
        p=fd.askopenfilename(filetypes=[('Сценарій OMEGA','*.json')])
        if p:
            doc=loads(read(p,131072));phrases=validate(doc);self.script=doc;self.phrase.set(phrases[self.key.get()])
    def render_one(self,all_phrases=False):
        chosen=self.key.get()
        amended=edit(self.script,chosen,self.phrase.get())
        p=fd.asksaveasfilename(defaultextension='.zip')
        if not p:return
        # Keep the exact companion script; the pack permanently binds its SHA-256.
        script=Path(p).with_suffix('.script.json')
        if Path(p).exists() or script.exists():raise ValueError('Обери нову назву для ZIP і супутнього JSON.')
        def action():
            with TemporaryDirectory() as d:
                tmp=Path(d)/'author.json';tmp.write_bytes(dumps(amended))
                render(tmp,Path(p),None if all_phrases else [chosen]);write(script,tmp.read_bytes(),'.json')
            return ('84 фрази' if all_phrases else 'Фраза')+' · SHA сценарію зафіксовано. Лише LAB.'
        self.run_io(action)

    def save_project(self):
        p=fd.asksaveasfilename(defaultextension='.zip',filetypes=[('Проєкт OMEGA','*.zip')])
        if not p:return
        script=edit(self.script,self.key.get(),self.phrase.get())
        save_new(p,pack(self.font_doc,self.pal,script,self.dictionary.profile,self.logo))
        self.status.set('Профіль OMEGA збережено. OEM XML до ZIP не входить.')

    def open_project(self):
        if not self.dictionary.can_replace():return
        p=fd.askopenfilename(filetypes=[('Проєкт OMEGA','*.zip')])
        if not p:return
        d=self.dictionary
        f,pal,script,translation,logo=unpack(read(p,6_000_000),d.data,d.index,d.source)
        self.font_doc,self.pal,self.script,self.logo=f,pal,script,logo
        self.paint_glyph();self.paint_theme();self.phrase.set(validate(script)[self.key.get()])
        if translation is not None:d.install(translation)
        elif d.data is not None:
            from dictionary_tab import new_profile
            d.install(new_profile(d.index,d.source))
        if logo is not None:
            import base64
            self.image=tk.PhotoImage(data=base64.b64encode(logo))
            self.logo_view.configure(image=self.image,text='')
        else:self.logo_view.configure(image='',text='Заставку не вибрано')
        self.status.set('Резервну копію перевірено й відкрито.')

if __name__=='__main__':
    Studio().mainloop()
