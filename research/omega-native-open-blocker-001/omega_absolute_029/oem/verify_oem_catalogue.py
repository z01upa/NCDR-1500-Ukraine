"""Check Opel parts assertions *within* the specific catalogue row, without redistributing it.
python3 verify_oem_catalogue.py < downloaded-electrical-body-part-numbers.html
Exit 0 = the documented ordering cross-reference is present, never an OEM bench qualification.
"""
import hashlib, html.parser, json, sys
from pathlib import Path

class Rows(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(); self.rows=[]; self.row=None; self.cell=None
    def handle_starttag(self, tag, attrs):
        if tag=='tr': self.row=[]; self.cell=None
        elif tag in ('td','th') and self.row is not None: self.cell=[]
    def handle_data(self, data):
        if self.cell is not None: self.cell.append(data)
    def handle_endtag(self, tag):
        if tag in ('td','th') and self.cell is not None:
            self.row.append(' '.join(' '.join(self.cell).split()).casefold()); self.cell=None
        elif tag=='tr' and self.row is not None:
            self.rows.append(self.row); self.row=None; self.cell=None

def verify(raw):
    p=Rows(); p.feed(raw.decode('utf-8')); p.close()
    def match(gm, words, opel=None):
        return [i for i,row in enumerate(p.rows)
                if len(row)>=4 and row[0]=='10' and row[-1]==gm
                and (not opel or row[-2]==opel) and all(w in row[1] for w in words)]
    primary=match('9192612',['ncdr 1500','except vauxhall','9192613','17 80 097'],'17 80 096')
    exchange=match('9192613',['ncdr 1500','exchange','production no. 9226471','core return no. 95 17 146'],'17 80 097')
    alt=match('91157161',['ncdr 1500','for vauxhall'])
    in_scope=False
    if len(exchange)==1:
        i=exchange[0]
        # Exchange group scope is the nearest one-cell banner. It is not
        # copied from the independent non-exchange application's description.
        scopes=[r[0] for r in p.rows[:i] if len(r)==1 and r[0] in ('except vauxhall','for vauxhall')]
        in_scope=bool(scopes and scopes[-1]=='except vauxhall')
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'unique_rows':dict(original=len(primary),exchange=len(exchange),vauxhall=len(alt)),
            'exchange_under_non_vauxhall_scope':in_scope,
            'catalogue_cross_reference':all(len(a)==1 for a in [primary,exchange,alt]) and in_scope,
            'pcb_revision_confirmed':False,'native_session_confirmed':False}
if __name__=='__main__':
    data=sys.stdin.buffer.read()
    try: result=verify(data)
    except (UnicodeError,ValueError) as e: sys.exit('Unreadable catalogue: '+type(e).__name__)
    print(json.dumps(result,sort_keys=True));sys.exit(0 if result['catalogue_cross_reference'] else 1)
