import ctypes as c, wave
from pathlib import Path
import espeakng_loader as loader
lib=loader.load_library()
rate=lib.espeak_Initialize(2,0,str(Path(loader.get_data_path()).parent).encode(),0x8000)
if rate<=0: raise RuntimeError('espeak initialization failed')
chunks=[]
@c.CFUNCTYPE(c.c_int,c.c_void_p,c.c_int,c.c_void_p)
def receive(w,n,event):
    if w and n>0: chunks.append(c.string_at(w,n*2))
    return 0
lib.espeak_SetSynthCallback(receive)

def write(lang,text,path):
    if lib.espeak_SetVoiceByName(lang.encode()): raise ValueError('missing language '+lang)
    b=text.encode()+b'\0'
    chunks.clear()
    if lib.espeak_Synth(b,c.c_size_t(len(b)),0,1,0,1,None,None): raise RuntimeError('synthesis failed')
    with wave.open(str(path),'wb') as w:
        w.setparams((1,2,rate,0,'NONE','not compressed'))
        w.writeframes(b''.join(chunks))
