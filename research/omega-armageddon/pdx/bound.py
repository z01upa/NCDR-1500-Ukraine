"""Compile a lab PDX only against independently bound CTY identities."""
from hashlib import sha256
from struct import unpack_from
from compiler import compile_lab
from audit import verify
from cty_binding import verify_binding

LAB_CTY = '0c471382dc072d77b5381f2a3a0caeaf5997dc4b736f7ec7b23a0612702cfea5'


def binding(cty,pin,candidate,rows,claims,profile):
    if profile=='stock-shaped':
        return verify_binding(cty,pinned_cty_sha256=pin,candidate_cty_sha256=candidate,rows=rows,claims=claims)
    if profile!='947b-lab':
        raise ValueError('unknown CTY profile')
    if candidate!=LAB_CTY or pin!=LAB_CTY or sha256(cty).hexdigest()!=LAB_CTY:
        raise ValueError('wrong exact 947b lab CTY')
    if len(cty)!=272 or unpack_from('<HII',cty,84)!=(3,1,272):
        raise ValueError('wrong exact lab CTY structure')
    record=cty[94:]
    label=record[34:70].split(b'\0',1)[0]
    record_pin=sha256(record).hexdigest()
    if not rows or len(rows)!=len(claims):
        raise ValueError('one reviewed city claim per row required')
    for row,(owner,digest,mode) in zip(rows,claims,strict=True):
        if (type(owner) is not int or type(row.city_key) is not int or owner!=0 or row.city_key!=owner
                or row.city!=label or digest!=record_pin or mode!='exact'):
            raise ValueError('wrong 947b city binding')
    return dict(primary_rows=len(rows),distinct_ordinals=1,cty_sha256=LAB_CTY,native_accepted=False)


def verify_bound(raw,args,cty,*,cty_pin,cty_candidate,claims,profile='stock-shaped'):
    bounds,step,rows,partition,selection=args
    receipt=binding(cty,cty_pin,cty_candidate,rows,claims,profile)
    verify(raw,bounds,step,rows,partition,selection)
    return dict(receipt,profile=profile,secondary_rows=len(selection),pdx_sha256=sha256(raw).hexdigest())


def compile_bound(args,cty,*,cty_pin,cty_candidate,claims,profile='stock-shaped'):
    args=tuple(map(tuple,args))
    cty,claims=bytes(cty),tuple(tuple(c) for c in claims)
    binding(cty,cty_pin,cty_candidate,args[2],claims,profile)
    raw=compile_lab(*args)
    return raw,verify_bound(raw,args,cty,cty_pin=cty_pin,cty_candidate=cty_candidate,claims=claims,profile=profile)
