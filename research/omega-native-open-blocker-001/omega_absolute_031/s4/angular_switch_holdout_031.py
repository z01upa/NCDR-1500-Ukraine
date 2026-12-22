"""Direct geographic stress test of deterministic curvature-based switches that appear selective on EUZ."""
from pathlib import Path
import json,sys,tempfile
import angular_holdout_031 as a
def switch(work,out):
 original='int models[]={status(sec,d),status(c,d),status(sto,d),fixed};'
 patch=r"""
 P arms15[8],arms8[8];bool any15=false,any30=false;for (int k=0;k<d;k++){
    auto v=r[k],w=sec[k];double dot=(double)v.x*w.x+(double)v.y*w.y,cross=(double)v.x*w.y-(double)v.y*w.x;
    bool nonzero=nz(v)&&nz(w);bool b15=nonzero&&(dot<=0||abs(cross)>=0.2679491924311227*dot);bool b30=nonzero&&(dot<=0||abs(cross)>=0.5773502691896257*dot);
    any15|=b15;any30|=b30;arms15[k]=b15?w:v;arms8[k]=max(abs(v.x),abs(v.y))<=8?w:v;
 }
 int models[]={any15?status(sec,d):base,any30?status(sec,d):base,status(arms15,d),status(arms8,d)};
"""
 assert a.H.count(original)==1;a.H=a.H.replace(original,patch)
 with tempfile.TemporaryDirectory(dir=work) as tmp:
  tmpout=Path(tmp)/'metrics';p=a.P;a.P=p.replace('S4_TRANSITION_REPORT','S4_TRANSITION_REPORT')
  # Reuse the full report algorithm but give its intermediate private files their own names.
  import inspect
  txt=inspect.getsource(a.run)
  assert txt.count("'.transition.private.json'")==1
  txt=txt.replace("'.transition.private.json'","'.thresholds.private.json'")
  ns=dict(a.__dict__);ns['__file__']=a.__file__;exec(txt,ns);ns['run'](work,tmpout)
  d=json.loads(tmpout.read_text());d['models']=['second iff any arm angular deviation >=15deg','second iff any arm deviation >=30deg','per arm second iff its angular deviation >=15deg','per arm second iff first step Linf <=8 E5 units'];d['scope']+=' Same fixed thresholds for every head; these thresholds are geometric hypotheses only. Strict directions via integer cross-products; angles use dot/cross threshold.'
  out.write_text(json.dumps(d,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':switch(*map(Path,sys.argv[1:]))
