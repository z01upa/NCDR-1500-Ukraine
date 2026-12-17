"""Query metadata of locally authorized LK841 UI dictionaries; no strings or repack files."""
import argparse
import json
from pathlib import Path
import re
from xml.etree import ElementTree as ET
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from cid_assets import read,digest

COUNT=1344
NAMES=('dict_de.xml','dict_en-gb.xml','dict_en-us.xml','dict_es.xml','dict_fr.xml','dict_index.xml','dict_it.xml')
KNOWN='6d98ad978cbfeb22b7dcae086a0bdd0fb7eef39f3baf5959a9d464428179b3a7'
def root(data):
    if len(data)>131072 or re.search(br'<!\s*(DOCTYPE|ENTITY)',data,re.I):
        raise ValueError('unexpected XML size or declarations')
    return ET.fromstring(data.decode('utf-8-sig'))
def values(data):
    doc=root(data)
    if (doc.tag!='Dictionary' or doc.attrib or len(doc)!=COUNT or
        any(x.tag!='V' or x.attrib or len(x) or x.text is None for x in doc)):
        raise ValueError('not the observed positional dictionary shape')
    return [x.text for x in doc]
def inspect(files,error_screen=None):
    if set(files)!=set(NAMES):raise ValueError('expected exact seven dictionary files')
    contents={k:values(b) for k,b in files.items()}
    index=contents['dict_index.xml']
    if any(not k.strip() for k in index) or len(set(index))!=COUNT:
        raise ValueError('duplicate or empty positional index key')
    hashes={k:digest(b) for k,b in files.items()}
    aggregate=digest(''.join(f'{n} {hashes[n]}\n' for n in NAMES).encode('ascii'))
    ref='BC_Setup_LanguageMessage_ErrorReadCD'
    refs=None if error_screen is None else sum(e.text==ref for e in root(error_screen).iter('Literal'))
    return dict(scope='LK841_UI_DICTIONARY_METADATA_NOT_CID_OR_NAV_VOICE',positions=COUNT,
                files=len(files),sha256=aggregate,known_lk841_hash_match=aggregate==KNOWN,
                read_cd_error_index=index.index(ref) if ref in index else None,
                read_cd_screen_literal_count=refs,
                literal_controls={k:{c:sum(s.count(c) for s in text) for c in ('[br:]','%s','%d')}
                 for k,text in contents.items() if k!='dict_index.xml'},native_accepted=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('directory',type=Path)
    p.add_argument('--screen',type=Path);a=p.parse_args()
    try: print(json.dumps(inspect({k:read(a.directory/k) for k in NAMES},
                                 read(a.screen) if a.screen else None),indent=2,sort_keys=True))
    except (OSError,ValueError,ET.ParseError) as e:p.exit(2,f'NO_GO: {e}\n')
