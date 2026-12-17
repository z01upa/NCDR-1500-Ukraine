"""Local CID and voice laboratory command line. Never talks to hardware or network."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from cid_assets import (author_font,validate_font,set_pixel,import_bdf,export_bdf,palette_default,
    palette_set,validate_palette,logo_prepare,read,write,loads,dumps,digest)
import voice_tools as v
from studio import inspect_audio,kind,validate_profile,make_pack,verify_pack

SCOPE='OMEGA_LANGUAGE_VOICE_LAB_ONLY_NO_GO'
MAX_BANK=25_000_000

def font(path):
    raw=read(path)
    return import_bdf(raw) if Path(path).suffix.lower()=='.bdf' else validate_font(loads(raw))

def play(raw):
    # Always decode and bound local audio before handing it to any player.
    wav,_=v.normalize(v.ffdecode(raw))
    with TemporaryDirectory() as d:
        p=Path(d)/'preview.wav';p.write_bytes(wav)
        if shutil.which('afplay'): command=['afplay',str(p)]
        elif shutil.which('ffplay'): command=['ffplay','-loglevel','error','-autoexit','-nodisp',
                                             '-protocol_whitelist','file,pipe',str(p)]
        else:raise ValueError('no local audio player')
        subprocess.run(command,check=True,timeout=15)
    return dict(scope=SCOPE,**inspect_audio(wav))

def verify_components(parts):
    f=validate_font(loads(parts['cid-font.json']),full=True)
    palette=validate_palette(loads(parts['cid-palettes.json']))
    result={'glyphs':len(f['glyphs']),'palette_modes':len(palette)-1}
    if 'boot-logo.png' in parts:
        prepared,n=logo_prepare(parts['boot-logo.png'])
        if prepared!=parts['boot-logo.png']:
            raise ValueError('logo must first be exported via logo-prepare')
        result['logo_colors']=n
    if 'voice-source.zip' in parts:
        with TemporaryDirectory() as temp:
            p=Path(temp)/'voice.zip';p.write_bytes(parts['voice-source.zip'])
            raw=parts.get('author-script.json')
            result['voice']=verify_pack(p,author_terms=v.validate(loads(raw)) if raw is not None else None,
                                          script_sha256=digest(raw) if raw is not None else None)
    elif 'author-script.json' in parts:
        raise ValueError('script pin requires its verified audio bank')
    return result

def assemble(out,parts):
    report=verify_components(parts)
    report.update(scope=SCOPE,native_accepted=False,sha256={k:digest(b) for k,b in parts.items()})
    if Path(out).suffix!='.zip':raise ValueError('expected laboratory ZIP')
    with ZipFile(out,'x') as z:
        for name,raw in {**dict(sorted(parts.items())),'manifest.json':dumps(report)}.items():
            z.writestr(ZipInfo(name),raw,compress_type=ZIP_DEFLATED,compresslevel=9)
    return validate_bundle(out)

def validate_bundle(path):
    limits={'cid-font.json':131072,'cid-palettes.json':4096,'boot-logo.png':150000,
            'voice-source.zip':MAX_BANK,'author-script.json':131072,'manifest.json':131072}
    with ZipFile(path) as z:
        i=z.infolist()
        names={t.filename for t in i}
        if (len(names)!=len(i) or not {'cid-font.json','cid-palettes.json','manifest.json'}<=names
                or not names<=set(limits) or any(not 0<t.file_size<=limits[t.filename] for t in i)):
            raise ValueError('invalid laboratory project inventory')
        parts={k:z.read(k) for k in names-{'manifest.json'}}
        actual=verify_components(parts)
        actual.update(scope=SCOPE,native_accepted=False,sha256={k:digest(b) for k,b in parts.items()})
        if loads(z.read('manifest.json'))!=actual:raise ValueError('project manifest mismatch')
    return actual

def main():
    p=argparse.ArgumentParser(description=__doc__)
    ps=p.add_subparsers(dest='cmd',required=True)
    def cmd(name,*args):
        s=ps.add_parser(name)
        for k in args:s.add_argument(k,type=Path)
        return s
    cmd('font-new','output')
    for name in ('font-bdf-out','font-bdf-in'):
        cmd(name,'input','output')
    a=cmd('font-show','input');a.add_argument('character')
    a=cmd('font-pixel','input','output');a.add_argument('character');a.add_argument('x',type=int);a.add_argument('y',type=int);a.add_argument('value',choices=('0','1'))
    cmd('palette-new','output')
    a=cmd('palette-set','input','output');a.add_argument('mode');a.add_argument('role');a.add_argument('rgb')
    a=cmd('logo-prepare','input','output');a.add_argument('--rights-confirmed',action='store_true')
    cmd('script-new','output')
    a=cmd('script-edit','input','output');a.add_argument('key');a.add_argument('text')
    a=cmd('voice-render','script','output');a.add_argument('--only',action='append')
    cmd('voice-verify','script','pack')
    a=cmd('tts-plan','script');a.add_argument('provider',choices=('local','elevenlabs','other'))
    for n in ('voice-inspect','voice-play','stock-index'):cmd(n,'input')
    cmd('voice-wav','input','output')
    a=cmd('voice-import-compile','profile','output');a.add_argument('--preview',action='store_true')
    a=cmd('project-build','font','palette','output')
    for n in ('logo','voice','script'):a.add_argument('--'+n,type=Path)
    cmd('project-verify','input')
    x=p.parse_args()
    result={'scope':SCOPE,'native_accepted':False}
    try:
        match x.cmd:
            case 'font-new':write(x.output,dumps(author_font()),'.json')
            case 'font-bdf-out':write(x.output,export_bdf(font(x.input)),'.bdf')
            case 'font-bdf-in':write(x.output,dumps(import_bdf(read(x.input))),'.json')
            case 'font-show':
                g=font(x.input)['glyphs'][x.character]
                print('\n'.join(''.join('█' if row&(16>>i) else '·' for i in range(5)) for row in g))
                return
            case 'font-pixel':write(x.output,dumps(set_pixel(font(x.input),x.character,x.x,x.y,x.value=='1')),'.json')
            case 'palette-new':write(x.output,dumps(palette_default()),'.json')
            case 'palette-set':write(x.output,dumps(palette_set(loads(read(x.input)),x.mode,x.role,x.rgb)),'.json')
            case 'logo-prepare':
                if not x.rights_confirmed:raise ValueError('confirm rights to the image explicitly')
                raw,n=logo_prepare(read(x.input,1_000_000));write(x.output,raw,'.png');result.update(colors=n,sha256=digest(raw))
            case 'script-new':write(x.output,dumps(v.base()),'.json')
            case 'script-edit':write(x.output,dumps(v.edit(loads(read(x.input)),x.key,x.text)),'.json')
            case 'voice-render':result=v.render(x.script,x.output,x.only)
            case 'voice-verify':result=v.verify_edited(x.script,x.pack)
            case 'tts-plan':result=v.text_plan(x.script,x.provider)
            case 'voice-inspect':
                b=read(x.input,4_000_000);f=kind(b)
                result.update(format=f,sha256=digest(b),**(v.wav_header(b) if f=='wav' else {}))
            case 'voice-play':result=play(read(x.input,4_000_000))
            case 'voice-wav':
                b,m=v.normalize(v.ffdecode(read(x.input,4_000_000)))
                write(x.output,b,'.wav');result.update(**inspect_audio(b),**m)
            case 'voice-import-compile':result=make_pack(validate_profile(loads(read(x.profile,32_000_000))),x.output,preview=x.preview)
            case 'stock-index':result=v.stock_structure(read(x.input,2_000_000))
            case 'project-build':
                a={'cid-font.json':read(x.font),'cid-palettes.json':read(x.palette,4096)}
                for opt,name,limit in ((x.logo,'boot-logo.png',150000),(x.voice,'voice-source.zip',MAX_BANK),
                                       (x.script,'author-script.json',131072)):
                    if opt:a[name]=read(opt,limit)
                result=assemble(x.output,a)
            case 'project-verify':result=validate_bundle(x.input)
        print(json.dumps(result,ensure_ascii=False,sort_keys=True,indent=2))
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as e:
        p.exit(2,f'NO_GO: {e}\n')

if __name__=='__main__':
    main()
