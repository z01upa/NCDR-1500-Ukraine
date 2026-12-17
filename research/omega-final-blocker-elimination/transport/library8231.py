"""Offline PDX library experiment: stock catalogue ID and mode, synthetic label."""
import library_pdx as lab
from city_match import label
from pdx_inspect import inflate, FIELDS, row, require, INDEX
from category import catalogue
from pathlib import Path
import sys,json,struct
from copy import deepcopy

def run(source,mp0,cty,out):
    require(lab.digest(cty)=='99719c98ab982b13aa3bb7ebf1d12a5edde04413828303e33cd22193c88eda07','CTY pin')
    c=inflate(cty.read_bytes())[0]
    require(struct.unpack_from('<HII',c,84)==(3,1,272) and label(c,0,1)==b'KHARKIV','one-city CTY')
    emit=lab.emit
    def keyed(doc):
        doc=deepcopy(doc)
        doc['dataset']=c[48:64].rstrip(b'\0').decode('ascii')
        require(len(doc['categories'])==1,'one category')
        for cat in doc['categories']:
            require(cat['id']==1 and cat['mode']==1 and cat['label']=='LAB LIBRARY','explicit synthetic source category')
            cat.update(id=8231,mode=2)
            for r in cat['points']:
                require(r['city']=='KHARKIV','city')
                r['city_key']=0
        return emit(doc)
    lab.emit=keyed
    try:
        report=lab.make(source,'b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52',mp0,out)
    finally:
        lab.emit=emit
    b=inflate(out.read_bytes())[0]; h=FIELDS.unpack_from(b,94)
    require(catalogue(b)=={8231:(b'LAB LIBRARY',14,1,3,2)},'offline library category readback')
    require(b[48:64]==c[48:64],'dataset marker')
    counts=[]
    for i,p,end in [(h[9],h[11],h[13]),(h[13],h[15],len(b))]:
        n=0
        for key,num,offset in INDEX.iter_unpack(b[i:p]):
            if i==h[9]: require(key==0,'directory key')
            q=p+offset
            for _ in range(num):
                r,q=row(b,q,end)
                require(r.city==label(c,r.city_key,1),'city link')
                n+=1
        require(n==14,'count'); counts.append(n)
    report.update(city_key=0,cty_sha256=lab.digest(cty),matched_per_section=counts,stock_headers_equal=b[:64]==c[:64],reference_category_id=8231,reference_category_mode=2,synthetic_label=True,native_accepted=False)
    return report
if __name__=='__main__':print(json.dumps(run(*map(Path,sys.argv[1:])),indent=2))
