"""Versioned multi-resource local project backups. No OEM source XML in the archive."""
import zipfile
from io import BytesIO

from cid_assets import digest, dumps, loads, validate_font, validate_palette, logo_prepare
from voice_tools import validate as valid_voice
from dictionary_tab import checked_profile

FILES={'font.json','palette.json','voice-script.json','dictionary-overlay.json','logo.png'}
REQUIRED={'font.json','palette.json','voice-script.json'}
SCHEMA='omega.studio.project.v3'

def pack(font, palette, script, translation=None, logo=None):
    files={'font.json':dumps(validate_font(font,full=True)),
           'palette.json':dumps(validate_palette(palette)),
           'voice-script.json':dumps(script)}
    valid_voice(script)
    if translation is not None:files['dictionary-overlay.json']=dumps(translation)
    if logo is not None:files['logo.png']=logo_prepare(logo)[0]
    meta=dict(schema=SCHEMA,native_accepted=False,sha256={n:digest(b) for n,b in files.items()})
    buff=BytesIO()
    with zipfile.ZipFile(buff,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for name,payload in sorted({**files,'manifest.json':dumps(meta)}.items()):
            entry=zipfile.ZipInfo(name,(2000,1,1,0,0,0))
            entry.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(entry,payload)
    return buff.getvalue()

def unpack(raw, data=None, index=None, source=None):
    with zipfile.ZipFile(BytesIO(raw)) as z:
        names=z.namelist()
        if (len(set(names))!=len(names) or 'manifest.json' not in names or not REQUIRED<=set(names)
            or set(names)-FILES-{'manifest.json'} or sum(m.file_size for m in z.infolist())>6_000_000):
            raise ValueError('Unexpected local backup layout')
        meta=loads(z.read('manifest.json'))
        if (not isinstance(meta,dict) or set(meta)!={'schema','native_accepted','sha256'} or
            meta['schema']!=SCHEMA or meta['native_accepted'] is not False or not isinstance(meta['sha256'],dict)
            or set(meta['sha256'])!=set(names)-{'manifest.json'}):
            raise ValueError('Unexpected local backup manifest')
        values={n:z.read(n) for n in meta['sha256']}
        if any(digest(v)!=meta['sha256'][n] for n,v in values.items()):
            raise ValueError('Local backup checksum mismatch')
        font=validate_font(loads(values['font.json']),full=True)
        palette=validate_palette(loads(values['palette.json']))
        script=loads(values['voice-script.json']);valid_voice(script)
        translation=None
        if 'dictionary-overlay.json' in values:
            if data is None:raise ValueError('Відкрий відповідну локальну пару XML LK841 перед відновленням.')
            translation=checked_profile(loads(values['dictionary-overlay.json']),data,index,source)
        logo=logo_prepare(values['logo.png'])[0] if 'logo.png' in values else None
        return font,palette,script,translation,logo
