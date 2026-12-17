import math,shutil,struct,subprocess,sys,tempfile,unittest,wave
from pathlib import Path
import polycodec as q

class Tests(unittest.TestCase):
 def test_resampling(self):
    self.assertEqual(q.resample((4,)*960,96000),(4,)*176)
    self.assertEqual(q.resample((8,)*80,8000),(8,)*176)
 def test_negative(self):
    ref=(0,)*8000
    with self.assertRaises(ValueError): q.compile_token(ref)
    with self.assertRaises(ValueError): q.metrics(ref,b'\x02')
    with self.assertRaises(ValueError): q.read(b'RIFF')
 def test_channel_clip(self):
    import io
    b=io.BytesIO()
    with wave.open(b,"wb") as w:
        w.setparams((2,2,8000,0,"NONE","not compressed"))
        w.writeframes(struct.pack("<hh",32767,-32767)*900)
    with self.assertRaisesRegex(ValueError,"clipped source channel"): q.read(b.getvalue())
 def test_ffmpeg_oracle(self):
    if not shutil.which('ffmpeg'): self.skipTest('FFmpeg optional independent oracle')
    ref=tuple(int(13000*math.sin(k*.1)) for k in range(4001))
    token,_=q.compile_token(ref)
    fmt=struct.pack('<HHIIHHH',16,1,17640,8820,1,4,0)
    wav=b'RIFF'+struct.pack('<I',38+len(token))+b'WAVEfmt '+struct.pack('<I',18)+fmt+b'data'+struct.pack('<I',len(token))+token
    raw=subprocess.run(['ffmpeg','-v','error','-c:a','adpcm_ima_oki','-i','pipe:0','-f','s16le','pipe:1'],input=wav,stdout=subprocess.PIPE,check=True).stdout
    self.assertEqual(raw,struct.pack('<%dh'%(len(token)*2),*q.decode(token)))
 def test_cli(self):
    with tempfile.TemporaryDirectory() as t:
        d=Path(t)
        with wave.open(str(d/'left.wav'),'wb') as w:
            w.setparams((1,2,44100,0,'NONE','not compressed'))
            w.writeframes(struct.pack('<5000h',*(int(12000*math.sin(k*.11)) for k in range(5000))))
        m=d/'bank.json';m.write_text('{"language":"sv-SE","clips":["left"]}')
        def run(*args,ok=True):
            r=subprocess.run([sys.executable,'-B','polycodec.py',*args],cwd=Path(__file__).parent,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            self.assertEqual(r.returncode==0,ok,r.stderr)
        run('bank',m,d/'a.zip');run('bank',m,d/'b.zip')
        self.assertEqual((d/'a.zip').read_bytes(),(d/'b.zip').read_bytes())
        run('encode',d/'left.wav',d/'c.voxlab')
        run('verify',d/'left.wav',d/'c.voxlab')
        run('encode',d/'left.wav',d/'c.voxlab',ok=False)
        (d/'c.voxlab').write_bytes(bytes((d/'c.voxlab').stat().st_size))
        run('verify',d/'left.wav',d/'c.voxlab',ok=False)
