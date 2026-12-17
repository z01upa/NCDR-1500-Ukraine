"""Analyze recorded stock Delft/Aalbeke observations, never authenticate or grant GO."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
if __package__:
    from .pair import BNL_ISO, BNL_MP0, unique
else:
    sys.path.insert(0, str(HERE))
    from pair import BNL_ISO, BNL_MP0, unique

DIRECTIONS = ('OUDE DELFT → BAGIJNHOF', 'BAGIJNHOF → OUDE DELFT')
HOUSES = ('DELFT/BAGIJNHOF/84', 'AALBEKE/DOOMANSTRAAT/6',
          'DELFT/OUDE DELFT/125', 'DELFT/OUDE DELFT/194', 'DELFT/OUDE DELFT/210')
STREET_STAGES = ('listed', 'street_selected', 'map_preview', 'destination_offered')
AALBEKE_PIN = sha256(HOUSES[1].encode('ascii')).hexdigest()


def digest(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def label(value):
    return ' '.join(value.upper().split()) if type(value) is str else ''


def list_result(scan, target):
    if type(scan) is not dict or scan.get('clear_filter') is not True or scan.get('failure') is not False:
        return 'UNKNOWN'
    pages = scan.get('pages')
    if type(pages) is not list or not pages:
        return 'UNKNOWN'
    first = scan.get('first_visible') is True
    last = scan.get('last_visible') is True
    count = scan.get('reported_total')
    if count is not None and (type(count) is not int or count < 0):
        return 'UNKNOWN'
    combined = []
    for index,page in enumerate(pages):
        if (type(page) is not dict or type(page.get('start')) is not int
                or page['start'] < 0 or not digest(page.get('frame_sha256'))
                or type(page.get('rows')) is not list):
            return 'UNKNOWN'
        rows = [label(row) for row in page['rows']]
        if any(not row for row in rows):
            return 'UNKNOWN'
        start = page['start']
        if not index and start != 0:
            return 'UNKNOWN'
        if index and (start >= len(combined) or not rows):
            return 'UNKNOWN'
        overlap = len(combined)-start
        if overlap and (overlap >= len(rows) or combined[start:] != rows[:overlap]):
            return 'UNKNOWN'
        combined.extend(rows[overlap:])
    if len({page['frame_sha256'] for page in pages}) != len(pages):
        return 'UNKNOWN'
    if count is not None and (count < len(combined) or first and last and count != len(combined)):
        return 'UNKNOWN'
    if combined and scan.get('empty_message_visible') is True:
        return 'UNKNOWN'
    aliases = {'BAGIJNHOF','BAGIJN HOF'} if target=='BAGIJNHOF' else {target}
    if any(x in aliases for x in combined):
        return 'PRESENT'
    if not combined and scan.get('empty_message_visible') is not True:
        return 'UNKNOWN'
    return 'ABSENT' if first and last else 'UNKNOWN'


def house_result(entry, number):
    if type(entry) is not dict or entry.get('requested')!=number:
        return 'UNKNOWN'
    state,actual=entry.get('result'),entry.get('selected')
    if state=='accepted' and actual==number:
        return 'EXACT'
    if state=='accepted' and type(actual) is str and actual.strip() and actual!=number:
        return 'SUBSTITUTED'
    if state in ('rejected','field_unavailable','street_only') and actual is None:
        return state.upper()
    return 'UNKNOWN'


def numberless_result(entry):
    """Separate observed UI stages; never infer an underlying resource dependency."""
    unknown = dict.fromkeys(STREET_STAGES, 'UNKNOWN')
    if (type(entry) is not dict or label(entry.get('city')) != 'DELFT'
            or label(entry.get('street')) != 'OUDE DELFT'
            or entry.get('fresh_address_input') is not True
            or entry.get('number_was_blank') is not True
            or entry.get('digits_entered') is not False or entry.get('read_error') is not False
            or entry.get('route_started') is not False):
        return unknown
    if any(k in entry and type(entry[k]) is not bool for k in STREET_STAGES):
        return unknown
    if (entry.get('listed') is False and any(entry.get(k) is True for k in STREET_STAGES[1:])
            or entry.get('street_selected') is False and
            any(entry.get(k) is True for k in STREET_STAGES[2:])):
        return unknown
    return {k:('OBSERVED' if entry[k] else 'NOT_OBSERVED') if k in entry else 'UNKNOWN'
            for k in STREET_STAGES}


def review(data, *, metric=None):
    if (type(data) is not dict or (data.get('image_sha256'),data.get('mp0_sha256'))!=(BNL_ISO,BNL_MP0)
            or data.get('environment')!='NCDR1500' or data.get('unmodified') is not True
            or data.get('stationary') is not True or data.get('firmware_update') is not False):
        raise ValueError('unconfirmed stock setting or wrong media pins')
    sessions=data.get('sessions')
    if (type(sessions) is not list or len(sessions)!=2 or any(type(s) is not dict for s in sessions)
            or [s.get('phase') for s in sessions]!=['open','reopen']):
        raise ValueError('need open and reopen accounts')
    ids=[s.get('recording_sha256') for s in sessions]
    if not all(map(digest,ids)) or len(set(ids))!=2:
        raise ValueError('distinct recording digests required')
    closed=data.get('stock_close_observed') is True
    interpretations=[]
    for i,s in enumerate(sessions):
        scans,houses=s.get('intersections'),s.get('houses')
        scans=scans if type(scans) is dict else {}
        houses=houses if type(houses) is dict else {}
        observed=s.get('stock_open_observed') is True and (not i or closed)
        interpretations.append({'phase':s['phase'],
            'intersections':{k:list_result(scans.get(k),k.split(' → ')[1]) if observed else 'UNKNOWN' for k in DIRECTIONS},
            'houses':{k:house_result(houses.get(k),k.rsplit('/',1)[1]) if observed else 'UNKNOWN' for k in HOUSES}})
        if 'numberless_street' in s:
            interpretations[-1]['numberless_street'] = numberless_result(
                s['numberless_street'] if observed and s.get('cd_read_error') is not True else None)
    position=('UNRESOLVED',None)
    if metric is not None and all(s['houses'][HOUSES[1]]=='EXACT' for s in interpretations):
        if __package__:
            from s8.observe import review as observe_position
        else:
            sys.path.insert(0,str(HERE.parent/'s8'))
            from observe import review as observe_position
        shapes,captures,tolerance,shape_pin=metric
        if [c.get('recording_sha256') for c in captures]!=ids:
            raise ValueError('S8 metric recordings not bound to same sessions')
        position=observe_position(shapes,captures,tolerance_m=tolerance,
                                  query_pin=AALBEKE_PIN,mp0_pin=BNL_MP0,shape_pin=shape_pin)
    return {'sessions':interpretations,'aalbeke_position':position,
            'native_claim':'MANUAL_REVIEW_ONLY; NO_GO'}


if __name__=='__main__':
    try:
        _,path=sys.argv
        print(json.dumps(review(json.loads(Path(path).read_bytes(),object_pairs_hook=unique)),ensure_ascii=False))
    except (ValueError,TypeError,OSError,KeyError) as exc:
        print('NO_GO:',exc,file=sys.stderr)
        sys.exit(2)
    sys.exit(3)
