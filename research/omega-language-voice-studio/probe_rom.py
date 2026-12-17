"""ROM metadata replay for the exact previously reviewed LK841 image; never write ROM files."""
from pathlib import Path
from struct import unpack_from
import json
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from cid_assets import digest
from headunit_dict import inspect,NAMES

HERE=Path(__file__).resolve().parent
GEOM=HERE.parent/'geometry_breakthrough'
DECODE=GEOM/'astra_final_breakthrough'
sys.path[:0]=[str(DECODE),str(GEOM/'module_recovery_v13')]
from decode_nk import decode_packet
from recover_modules import ce_blocks

def run(inp, local_dictionary_dir=None):
    raw=inp.read_bytes()
    report=json.loads((DECODE/'decoded/decode_report.json').read_bytes())
    mapping=json.loads((DECODE/'decoded/address_map.json').read_bytes())
    if len(raw)!=11021915 or digest(raw)!=report['input_sha256'] or not report['complete']:
        raise ValueError('only reviewed unmodified LK841 image is supported')
    lo,hi=mapping['base'],mapping['end']
    img=bytearray(hi-lo);region=[]
    for p in report['packets']:
        b,end,_=decode_packet(raw,p['payload_offset'],p['declared_size'])
        if end!=p['end_offset'] or digest(b)!=p['sha256'] or p['status']!='ok':
            raise ValueError('decoded packet differs from reviewed hash')
        start=p['address'];stop=start+len(b)
        if not lo<=start<stop<=hi:raise ValueError('image address bounds')
        img[start-lo:stop-lo]=b;region.append((start,stop))
    # Table and files may cross adjacent packet boundaries.
    merged=[]
    for a,b in sorted(region):
        if merged and a<merged[-1][1]:raise ValueError('overlap')
        if merged and a==merged[-1][1]:merged[-1]=(merged[-1][0],b)
        else:merged.append((a,b))
    def bounds(v,n):
        if not 0<n<=5_000_000 or not any(a<=v and v+n<=b for a,b in merged):
            raise ValueError('record outside mapped ROM')
        return v-lo
    def cstr(v):
        at=bounds(v,1);end=img.find(0,at,at+120)
        if end<0:raise ValueError('unterminated name')
        bounds(v,end-at+1)
        return bytes(img[at:end]).decode('ascii')
    shape=mapping['rom_candidates'][0]
    num=shape['romhdr_fields'][12]
    table=shape['romhdr_va']+84+32*shape['nummods']
    if num!=619:raise ValueError('unexpected ROM revision')
    wanted=set(NAMES)|{'LanguageSetting_ErrorReadCD.xml'}
    selected={};names=set()
    for i in range(num):
        _,_,_,size,packed,name,payload=unpack_from('<7I',img,bounds(table+28*i,28))
        name=cstr(name)
        if name in names:raise ValueError('duplicate ROM file name')
        names.add(name)
        if name not in wanted:continue
        at=bounds(payload,packed)
        blob=bytes(img[at:at+packed])
        b=blob if size==packed else ce_blocks(blob)[0]
        if len(b)!=size:raise ValueError('wrong dictionary extent')
        selected[name]=b
    error=selected.pop('LanguageSetting_ErrorReadCD.xml')
    summary=inspect(selected,error)
    if not summary['known_lk841_hash_match'] or summary['read_cd_screen_literal_count']!=2:
        raise ValueError('dictionary signature not reviewed')
    if local_dictionary_dir is not None:
        # Explicit local, isolated copy from the owner’s already lawfully obtained bytes.
        # Do not extract firmware images, all ROM files or voice media in this mode.
        local_dictionary_dir=Path(local_dictionary_dir)
        local_dictionary_dir.mkdir(mode=0o700)
        for n in ('dict_index.xml','dict_en-gb.xml'):
            with (local_dictionary_dir/n).open('xb') as file:
                file.write(selected[n])
        summary['local_dictionary_copies']=2
    return dict(summary,rom_file_records=len(names),selected_resources_in_memory=8,nk_sha256=digest(raw),
                output_oem_payload=False)
if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('nk_bin',type=Path)
    parser.add_argument('--local-dictionary-dir',type=Path)
    args=parser.parse_args()
    print(json.dumps(run(args.nk_bin,args.local_dictionary_dir),sort_keys=True,indent=2))
