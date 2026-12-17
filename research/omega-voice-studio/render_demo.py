"""Generate the author's synthetic Ukrainian source clips with local eSpeak NG only."""
import argparse,base64,json
from pathlib import Path
import subprocess
import sys
import tempfile
from studio import HERE,DEMO,PROFILE,SCOPE,catalog,kind,make_pack

def run(out,*,all_phrases):
    from local_tts import write
    if out.exists():raise ValueError('use a new output folder')
    out.mkdir()
    with tempfile.TemporaryDirectory() as temp:
        terms=catalog(); profile=dict(schema=PROFILE,name='OMEGA · синтетичний український',version=1,clips={})
        demo={}
        for k in (terms if all_phrases else DEMO):
            wav=Path(temp)/(k+'.wav')
            write('uk',terms[k],wav)
            raw=wav.read_bytes()
            profile['clips'][k]={'format':'wav','source':'synthetic','rights':'eSpeak NG uk; generated offline',
                                 'base64':base64.b64encode(raw).decode('ascii')}
            if k in DEMO:
                proc=subprocess.run(['ffmpeg','-v','error','-nostdin','-f','wav','-i','pipe:0',
                      '-ar','22050','-ac','1','-b:a','32k','-write_xing','0',
                      '-map_metadata','-1','-c:a','libmp3lame','-f','mp3','pipe:1'],
                      input=raw,capture_output=True,check=True,timeout=10)
                if kind(proc.stdout)!='mp3':raise ValueError('unexpected synthetic preview encoding')
                demo[k]={'format':'mp3','source':'synthetic','rights':'eSpeak NG uk; generated offline',
                         'base64':base64.b64encode(proc.stdout).decode('ascii')}
        proof=make_pack(profile,out/'OMEGA-UA-SYNTHETIC-SOURCE.zip',preview=not all_phrases)
        data=json.dumps(dict(catalog=terms,order=DEMO,demo=demo),ensure_ascii=False,separators=(',',':')).replace('<','\\u003c')
        marker='<!--OMEGA_VOICE_DATA-->'
        tpl=(HERE/'studio.template.html').read_text(encoding='utf8')
        if tpl.count(marker)!=1:raise ValueError('invalid template')
        (out/'OMEGA-VOICE-STUDIO.html').write_text(tpl.replace(marker,data),encoding='utf8')
        (out/'DEMO-PROOF.json').write_text(json.dumps({**proof,'engine':'eSpeak NG (espeakng-loader 0.2.4)',
                      'locale':'uk','recorded_demo_phrases':list(demo),'not_oem_audio':True},
                      sort_keys=True,indent=2)+'\n')
        return proof

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('output',type=Path);p.add_argument('--all-phrases',action='store_true')
    a=p.parse_args()
    print(json.dumps(run(a.output,all_phrases=a.all_phrases),sort_keys=True))
