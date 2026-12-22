"""Build/run additive experiment against SHA-pinned released ordinary S4 parser, without changing it."""
from pathlib import Path
import hashlib,json,subprocess,os,sys,argparse,tempfile
PIN='3e836e5ba082ddad4e29c412f62cf97d6dc93c508075852ccaeed7bcde276bf1'
H=r"""
U evol[3][4][3][3]={};
int status(P*r,int d){int a[8];if(signorder(r,d,a)!=1)return 0;return cy(a,d,true)?1:2;}
void evol_head(int d, int *ar,int *side,const vector<vector<P>>&shapes,P*r,P*c,bool hold){
 if(d<3)return;int base=status(r,d);P sec[8],sto[8];
 for(int k=0;k<d;k++){auto&v=shapes[ar[k]];bool rev=bool(side[k]);size_t n=v.size();
  P start=v[rev?n-1:0],last=start;sec[k]={0,0};int hit=0;
  for(size_t j=1;j<n;j++){P cur=v[rev?n-1-j:j];P delta=sub(cur,start);
   if(nz(sub(cur,last))&&nz(delta)){sec[k]=delta;if(++hit==2)break;} last=cur;}
  sto[k]=rev?P{-r[k].x,-r[k].y}:r[k];}
 int a[8];int fixed=signorder(r,d,a)==1 ? (is_sorted(a,a+d,greater<int>())?1:2):0;
 int models[]={status(sec,d),status(c,d),status(sto,d),fixed};
 for(int j=0;j<4;j++){evol[0][j][base][models[j]]++;evol[hold?2:1][j][base][models[j]]++;}
}
"""
P=r"""
{
 ofstream o(getenv("S4_TRANSITION_REPORT"));req(bool(o),"transition output");
 o<<"[";for(int c=0;c<3;c++){if(c)o<<",";o<<"[";for(int m=0;m<4;m++){if(m)o<<",";o<<"[";for(int a=0;a<3;a++){if(a)o<<",";o<<"[";for(int b=0;b<3;b++)o<<(b?",":"")<<evol[c][m][a][b];o<<"]";}o<<"]";}o<<"]";}o<<"]\n";}
"""
def run(work,out):
 src=Path(__file__).with_name('s4_science_031.cpp');assert hashlib.sha256(src.read_bytes()).hexdigest()==PIN
 s=src.read_text()
 for a,b in [('int main(int argc',H+'\nint main(int argc'),('bool save=argc==5&&(sampled(start[0])||sampled(start[1]));','bool save=true;'),('if(train)tiles.insert(t);','evol_head(d,ar,side,shapes,ray,chord,!train&&!tiles.count(t));if(train)tiles.insert(t);'),(' if(train){ofstream f',P+'\n if(train){ofstream f')]:
  assert s.count(a)==1;s=s.replace(a,b)
 with tempfile.TemporaryDirectory(dir=work) as temp:
  t=Path(temp);p=t/'experiment.cpp';exe=t/'study';p.write_text(s);subprocess.run(['g++','-O2','-std=c++17',str(p),'-lz','-o',str(exe)],check=True)
  res={}
  for f in sorted(work.glob('CD_*.MP0')):
   file=work/(f.stem+'.transition.private.json')
   subprocess.run([str(exe.resolve()),str(f.resolve()),str((work/'euz.tiles').resolve()),'hold'],check=True,env={**os.environ,'S4_TRANSITION_REPORT':str(file.resolve())},stdout=subprocess.DEVNULL)
   z=json.loads(file.read_bytes());old=json.loads((work/(f.stem+'.study.json')).read_bytes())['cohorts']
   for ix,oldix in [(0,0),(2,1)]:
    elig=sum(v['tests']['cyclic_tangent_cw'][0] for d,v in old[oldix].items() if int(d)>=3);match=sum(v['tests']['cyclic_tangent_cw'][1] for d,v in old[oldix].items() if int(d)>=3)
    assert sum(z[ix][0][1])==match and sum(z[ix][0][2])==elig-match
   res[f.stem]=z
  sums=[[[sum(z[2][m][a][b] for z in res.values()) for b in range(3)] for a in range(3)] for m in range(4)]
  out.write_text(json.dumps(dict(scope='Full frozen qualification and discovery tile exclusion; no geometry exported. Do not sum as independent logical nodes across overlapping control editions.',cohorts=['all physical','inside discovery tiles','outside all discovery tiles'],models=['outgoing second distinct vertex','endpoint chord','unoriented first S5 tangent','strict descending absolute CCW angle (fixed start, unlike cyclic)'],rows_cols=['tied_or_zero','matches','fails'],matrix='row=first outgoing tangent cyclic clockwise; column=competing model',editions=res,geographic_holdout_physical_total=sums,physical_generation_authorized=False),sort_keys=True,indent=2)+'\n')
if __name__=='__main__':run(*(Path(p) for p in sys.argv[1:]))
