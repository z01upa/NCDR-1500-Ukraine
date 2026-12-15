import unittest, io, wave, tempfile
from pathlib import Path
import voice
def render(i):
    buf=io.BytesIO()
    with wave.open(buf,'wb') as w:
        w.setparams((1,2,8000,0,'NONE','not compressed'))
        w.writeframes(i.to_bytes(2,'little')*900)
    return buf.getvalue()

class Test(unittest.TestCase):
    def test_cases(self):
        for n,end in [(1,'метр'),(2,'метри'),(11,'метрів'),(14,'метрів'),(21,'метр'),(22000,'кілометри')]:
            self.assertEqual(voice.distance('uk',n).split()[-1],end)
        self.assertEqual(voice.distance('ru',12000),'Через 12 километров')
    def test_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            for l in ('uk','ru'):
                for i,k in enumerate(voice.phrases(l),1): (d/(k+'.wav')).write_bytes(render(i))
                a,b=d/(l+'1.zip'),d/(l+'2.zip')
                voice.build(l,d,a)
                voice.build(l,d,b)
                self.assertEqual(voice.verify(l,a),voice.verify(l,b))
                with self.assertRaises(ValueError): voice.verify('ru' if l=='uk' else 'uk',a)
                with self.assertRaises(FileExistsError): voice.build(l,d,a)
    def test_invalid(self):
        for b in [render(1)[:-2],render(0)]:
            with self.assertRaises(ValueError): voice.inspect_audio(b)
        for c in [{},{k:render(1) for k in voice.phrases('ru')}]:
            with self.assertRaises(ValueError): voice.make('ru',c)
