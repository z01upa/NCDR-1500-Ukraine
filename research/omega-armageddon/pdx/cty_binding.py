"""Read-only preflight for reviewed PDX→CTY claims; not a city selector."""
from hashlib import sha256
from struct import unpack_from

def digest(raw):
    return sha256(raw).hexdigest()

def verify_binding(cty_logical, *, pinned_cty_sha256, candidate_cty_sha256, rows, claims):
    """Claims are (explicit ordinal, full CTY record SHA-256, label mode), per primary row.

    The pinned digest must come from independent revision admission, never the PDX
    plan. Label modes are exact or before_comma. Duplicate labels are not resolved
    here: the geographical city choice and claim provenance remain external.
    """
    if digest(cty_logical)!=pinned_cty_sha256 or candidate_cty_sha256!=pinned_cty_sha256:
        raise ValueError('PDX/CTY revision mismatch')
    if len(cty_logical)<94 or not cty_logical.startswith(b'SIEMENS\0'):
        raise ValueError('bad CTY header')
    kind,n,extent=unpack_from('<HII',cty_logical,84)
    if kind!=3 or n==0 or extent!=len(cty_logical) or extent!=94+n*178:
        raise ValueError('bad CTY extent/type')
    if not rows or len(rows)!=len(claims):
        raise ValueError('one reviewed city claim required per primary row')
    identities=set()
    for row, (ordinal,expected_record,mode) in zip(rows,claims,strict=True):
        if type(ordinal) is not int or type(row.city_key) is not int or ordinal!=row.city_key or not 0<=ordinal<n:
            raise ValueError('wrong CTY ordinal')
        pos=94+ordinal*178
        record=cty_logical[pos:pos+178]
        if digest(record)!=expected_record:
            raise ValueError('wrong CTY record')
        city=record[34:70].split(b'\0',1)[0]
        if mode=='before_comma':
            city=city.split(b',',1)[0]
        elif mode!='exact':
            raise ValueError('unreviewed label mode')
        if not city or city!=row.city:
            raise ValueError('wrong CTY label')
        identities.add(ordinal)
    return dict(primary_rows=len(rows), distinct_ordinals=len(identities),
                cty_sha256=pinned_cty_sha256, native_accepted=False)
