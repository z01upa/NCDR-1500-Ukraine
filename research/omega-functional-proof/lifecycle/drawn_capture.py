"""Review source-to-receipt binding, not device execution or authenticity."""
from pathlib import Path
import hashlib,json,sys,unicodedata
from stationary import contract,check_receipt,need
def digest(x):return hashlib.sha256(x).hexdigest()
def norm(x):return unicodedata.normalize('NFC',x).casefold()
def audit(doc,raw,menu,frames):
    events=doc['events']
    need(len(events)==12,'expected cold and reopen')
    need(len(menu)==2,'two menu captures required')
    hashes=set()
    for ix,m in enumerate(menu):
        e=events[4+6*ix]
        offset=e['offset']
        need(0<=offset<len(raw) and (offset==0 or raw[offset-1:offset]==b'\n'),'not at source line boundary')
        end=raw.find(b'\n',offset)
        need(end>offset,'unterminated source line')
        row=json.loads(raw[offset:end])
        need(row==m['source_event'],'source event mismatch')
        need(row['event']=='menu_drawn' and row['source']=='stock_menu' and row['session']==e['session'] and row['provider']==e['provider'],'source provenance differs')
        need(row['selection']==e['match'],'selection mismatch')
        need(row['frame_sha256']==digest(frames[ix]) and frames[ix].startswith(b'\x89PNG\r\n\x1a\n'),'unbound screenshot')
        need(row['frame_sha256'] not in hashes,'screenshot reused across sessions')
        hashes.add(row['frame_sha256'])
        items=row['visible_rows']
        need(type(row['visible_count']) is int and len(items)==row['visible_count'] and items,'visible count mismatch')
        need(all(type(x) is str and x.strip() for x in items),'empty or non-string row')
        need(len(set(map(norm,items)))==len(items),'duplicate visible rows')
        need(norm(e['match']) in set(map(norm,items)),'selection not visibly present')
        need(type(row['total_count']) is int and row['total_count']>=len(items),'total smaller than screen')
    return dict(bound_frames=2,session_counts=[m['source_event']['total_count'] for m in menu],
                manual_frame_review=True,native_accepted=False,status='NO_GO')
def main(iso,receipt,log,setup,menu,*frame):
    doc=json.loads(receipt.read_bytes())
    info=contract(iso)
    check_receipt(info,doc,log,setup)
    print(json.dumps(audit(doc,log.read_bytes(),json.loads(menu.read_bytes()),[f.read_bytes() for f in frame]),indent=2))
if __name__=='__main__':
    if len(sys.argv)!=8:raise SystemExit('usage: drawn_capture.py ISO receipt.json source.jsonl setup.json menu.json cold.png reopen.png')
    try:main(*map(Path,sys.argv[1:]))
    except (ValueError,KeyError,TypeError,OSError) as e:raise SystemExit('receipt rejected: '+str(e))
