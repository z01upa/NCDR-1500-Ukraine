#!/usr/bin/env python3
"""80-decimal replay of the original UK straight record that fixes the axis."""
from argparse import ArgumentParser
from decimal import Decimal as D, localcontext, ROUND_FLOOR
import json
from heldout_uk import Image, parcel
from frozen_survey_uk import UK

PI="3.1415926535897932384626433832795028841971693993751058209749445923078164062862089986280348253421170679"
P=635
E=426
def cosine(x):
    term=D(1);total=term; j=0
    while True:
        j+=1
        term=-term*x*x/((2*j-1)*(2*j))
        n=total+term
        if n==total:return n
        total=n

def audit(d):
    e,f,o,word,shape,u,v=next(q for q in parcel(d,P,checking=True) if q[0]==E)
    assert word==131 and len(shape)==2
    (x,y),(x1,y1)=shape
    with localcontext() as decimal_context:
        decimal_context.prec=80
        a=D(6378137); dtor=D(PI)/D(18000000);conversion=D(3937)/D(1200)
        dx=abs(x-x1)*dtor*conversion
        dy=abs(y-y1)*dtor*conversion
        theta=D((y+y1)//2)*dtor
        xx=dx*a*cosine(theta)
        cut=D(word)+D("0.5")
        upper=((cut*cut-xx*xx).sqrt()/dy)
        rows={}
        variants={"decimetre_minor":"6356752.3",
                  "full_wgs84_minor":str(a*(1-1/D("298.257223563")))}
        for k,z in variants.items():
            q=(xx*xx+(dy*D(z))**2).sqrt()
            n=int((q+D("0.5")).to_integral_value(rounding=ROUND_FLOOR))
            rows[k]=dict(b_m=z,signed_distance_from_next_round_threshold=str(q-cut),
                         output_units=n,matched_stored=n==word)
        assert rows["decimetre_minor"]["output_units"]==131
        assert rows["full_wgs84_minor"]["output_units"]==132
        return dict(scope="independent Decimal numerical witness, not native code",
                    iso_sha256=d.iso,member_sha256=d.member,parcel=P,S5=E,stored=word,
                    exclusive_upper_axis_b_at_a_6378137_m=str(upper),decimal_precision=80,candidates=rows)

if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("iso");a=p.parse_args()
    print(json.dumps(audit(Image(a.iso,UK)),indent=2,sort_keys=True))

