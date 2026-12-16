"""Read-only Navteq 2010/11 corpus check. Never interpret or execute a recipe."""
import argparse, hashlib, json, re
from pathlib import Path

SIMPLE = 'ABC RD STT'.split()
ZONED = 'AFF ASC CL CNY CT CTY FEA IL IOF MG1 MG2 MG3 MP0 PDX PTI PTP RL RT TYP'.split()
REGION = {'CONFIG','DB','GPS','TELEMAT','VOICE'}
UPDATE = {'CONFIG','DB','GPS','IDIS','LK841','SW','VOICE'}

def need(ok, msg):
    if not ok:
        raise ValueError(msg)

def layout(d):
    paths = [r['path'] for r in d['inventory']]
    need(len(paths) == d['files_count'] == len(set(p.casefold() for p in paths)), 'inventory')
    roots = {p.partition('/')[0] for p in paths if '/' in p}
    top = {p for p in paths if '/' not in p}
    is_update = d['disc'] == 'CD_7190'
    need(roots == (UPDATE if is_update else REGION), 'roots')
    need(top == ({'CDROM.TOC','VERSION.TXT'} if is_update else
                 {'CDROM.TOC','4M.DAT'} if d['disc'] in {'CD_7184','CD_7185','CD_7186'} else
                 {'CDROM.TOC'}), 'loose files')
    db = {p[3:] for p in paths if p.startswith('DB/')}
    abc = [p[:-4] for p in db if p.endswith('.ABC')]
    need(len(abc) == 1 and re.fullmatch('[A-Z]+',abc[0]), 'ABC')
    a = abc[0]
    required = {a+'.'+e for e in SIMPLE} | {a+'Z.'+e for e in ZONED} | {'ZONE.CFG'}
    need(required == db, 'DB stem/extension mismatch')
    return dict(disc=d['disc'],stem=a,db_files=len(db),classification='UPDATE_EXCLUDED' if is_update else 'REGIONAL_REFERENCE')

def check_recipe(text, area):
    # Only the observed flat copy/rename subsequence; not a script interpreter.
    lines = [s.strip().upper() for s in text.splitlines() if s.strip() and not s.strip().startswith(';')]
    start = lines.index('CD DB') + 1
    end = lines.index('CD ..',start)
    mg = []
    for line in lines[start:end]:
        if '.MG' not in line:
            continue
        fields = line.split()
        if fields[0]=='COPY' and len(fields)==3 and fields[-1]=='.':
            mg.append(('COPY', fields[1].rsplit(chr(92),1)[-1]))
        else:
            mg.append(tuple(fields))
    prefix = area+'Z.MG'
    required = []
    for i in (2,3,4):
        required.extend([('COPY',prefix+str(i)),('RENAME',prefix+str(i),prefix+str(i-1))])
    need(mg == required, 'MG source/target sequence')
    return ['MG2->MG1','MG3->MG2','MG4->MG3']

def sample(d, root):
    row = layout(d)
    need(row['classification'] == 'REGIONAL_REFERENCE', 'not regional')
    area = row['stem']
    inv = {r['path']:r for r in d['inventory']}
    def read(p):
        f = root / p
        need(not f.is_symlink() and not f.parent.is_symlink(), 'symlink')
        b = f.read_bytes()
        need(len(b) == inv[p]['bytes'] and hashlib.sha256(b).hexdigest() == inv[p]['sha256'], 'reference digest: '+p)
        return b
    toc = read('CDROM.TOC').decode('latin1')
    def field(key):
        rows = re.findall('^'+key+r':[ \t]*(.+)$',toc,re.M)
        need(len(rows)==1, key)
        return rows[0].strip()
    need(field('Volume')==d['disc'] and field('Area')==area and field('db').split('(')[0].upper()==area, 'TOC')
    version = field('Version')
    need(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+',version), 'TOC version')
    marker = area+version.replace('.','',2)
    need(read('DB/'+area+'.ABC')[48:64].split(bytes(1),1)[0] == marker.encode('ascii'), 'ABC metadata')
    zone = read('DB/ZONE.CFG').decode('ascii').upper().split()
    need(zone[:4]==[area,'=','10.1/DB','0123'] and len(zone)==6 and zone[4]=='1820'+d['disc'][3:], 'zone')
    for ext in ('MG1','MG2','MG3'):
        read('DB/'+area+'Z.'+ext)
    row['mg_copy_sequence'] = check_recipe(read('CONFIG/CREATE_CD').decode('latin1'),area)
    row.update(toc_version=version,matched_abc_marker=marker,matched_zone_identifier=zone[4])
    return row

def main():
    p=argparse.ArgumentParser()
    p.add_argument('manifest',type=Path)
    p.add_argument('samples',nargs='*',help='CD_7183=/extracted/root')
    a=p.parse_args()
    docs=json.loads(a.manifest.read_bytes())['discs']
    by_id={d['disc']:d for d in docs}
    need(len(docs)==9 and set(by_id)=={'CD_'+str(n) for n in (7178,7182,7183,7184,7185,7186,7187,7188,7190)},'corpus')
    checks=[]
    for arg in a.samples:
        k,root=arg.split('=',1)
        checks.append(sample(by_id[k],Path(root)))
    print(json.dumps(dict(layout=[layout(d) for d in docs],sample_checks=checks,
        native_acceptance=False,db_version=None,release='NO_GO'),sort_keys=True,indent=2))

if __name__=='__main__':
    main()
