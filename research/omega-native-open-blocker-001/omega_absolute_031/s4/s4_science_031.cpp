// Ordinary GIS S4 reader; aggregate results only. Compile C++17 -O2 -lz.
// INPUT: verified MP0 member, discovery tile store, discovery|holdout. No record writer.
#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <set>
#include <stdexcept>
#include <vector>
#include <zlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
using namespace std;
using B=unsigned char;using V=vector<B>;using I=long long;using U=uint64_t;
void req(bool yes,const char *s){if(!yes)throw runtime_error(s);}
unsigned u16(const B*p){return p[0]+(unsigned(p[1])<<8);}
unsigned u32(const B*p){return u16(p)+(unsigned(u16(p+2))<<16);}
int i16(const B*p){return int16_t(u16(p));}
int i32(const B*p){return int32_t(u32(p));}
struct P{I x,y;}; P sub(P a,P b){return {a.x-b.x,a.y-b.y};} bool nz(P p){return p.x||p.y;}
int polar(P a,P b){int h1=a.y<0||(a.y==0&&a.x<0),h2=b.y<0||(b.y==0&&b.x<0);if(h1!=h2)return h1-h2;
    __int128 k=(__int128)a.x*b.y-(__int128)a.y*b.x;return (k<0)-(k>0);}
struct E{unsigned short f,u[2];P chord[2],ray[2];unsigned char seen=0;};
vector<P> coords(const B*a,const B*b,int n,bool sign){vector<P> out;out.reserve(n);
 while(a<b){req(b-a>=10,"coordinate header");int k=u16(a);P p={i32(a+2),i32(a+6)};a+=10;out.push_back(p);
 req(b-a>=k*4,"coordinate deltas");while(k--){p.x+=sign?i16(a):int(u16(a));p.y+=i16(a+2);a+=4;out.push_back(p);}}
 req(int(out.size())==n,"coordinate count");return out;}
int ti(I x){return int(x>=0?x/10000:-((-x+9999)/10000));}
using Tile=pair<int,int>;
struct Res{U n=0,e=0;void add(bool x){n++;e+=x;}};
enum{ASC,C_DESC,ASC_SIDE, CCW,CW,FIXCCW,FIXCW, CH_CCW,CH_CW,CH_FIX, AGREE,CW_ROBUST, GROUPS};
const char*names[]={"ascending_slot","descending_slot","side_then_ascending_slot","cyclic_tangent_ccw","cyclic_tangent_cw","east_tangent_ccw","decreasing_absolute_ccw_bearing","cyclic_chord_ccw","cyclic_chord_cw","east_chord_ccw","chord_tangent_cyclic_order_agreement","cyclic_tangent_cw_robust_delta_box"};
struct Stat{U heads=0,arms=0,shaped=0,external=0,anytail=0,repeat=0,eqray=0,zero=0,side0=0;
 U hist[256]={};Res r[GROUPS];};
Stat stats[3][8]; // all, tiles outside discovery, physically reshaped or foreign opposite
int signorder(P *vec,int d,int *out){for(int i=0;i<d;i++)if(!nz(vec[i]))return -1;
 for(int i=0;i<d;i++){out[i]=i;for(int j=0;j<i;j++)if(polar(vec[i],vec[j])==0)return -2;}
 sort(out,out+d,[&](int a,int b){return polar(vec[a],vec[b])<0;}); return 1;}
bool cy(const int *order,int n,bool inv){for(int i=0;i<n;i++)
 if((order[(i+1)%n]-order[i]+n)%n!=(inv?n-1:1))return false;return true;}
void classify(Stat&s,int d,int ar[],int side[],int byte1,bool tail,P *r,P *c,bool shaped,bool foreign){
 s.heads++;s.arms+=d;s.shaped+=shaped;s.external+=foreign;s.anytail+=tail;s.hist[byte1]++;s.side0+=side[0]==0;
 bool asc=true,desc=true,sas=true,rep=false;for(int i=1;i<d;i++){asc&=ar[i-1]<=ar[i];desc&=ar[i-1]>=ar[i];sas&=make_pair(side[i-1],ar[i-1])<=make_pair(side[i],ar[i]);for(int j=0;j<i;j++)rep|=ar[i]==ar[j];}
 s.repeat+=rep;s.r[ASC].add(asc);s.r[C_DESC].add(desc);s.r[ASC_SIDE].add(sas);
 int o[8],p[8];int rs=signorder(r,d,o),cs=signorder(c,d,p);s.zero+=rs==-1;s.eqray+=rs==-2;
 if(rs==1){s.r[FIXCCW].add(is_sorted(o,o+d));s.r[FIXCW].add(is_sorted(o,o+d,greater<int>()));
 if(d>=3){s.r[CCW].add(cy(o,d,false));s.r[CW].add(cy(o,d,true));
 bool robust=true; for(int i=0;i<d;i++)for(int j=0;j<i;j++){
  I delta=r[i].x*r[j].y-r[i].y*r[j].x;I lim=llabs(r[i].x)+llabs(r[i].y)+llabs(r[j].x)+llabs(r[j].y)+2;
  if(llabs(delta)<=lim)robust=false;
 } if(robust)s.r[CW_ROBUST].add(cy(o,d,true));}}
 if(cs==1){s.r[CH_FIX].add(is_sorted(p,p+d));if(d>=3){s.r[CH_CCW].add(cy(p,d,false));s.r[CH_CW].add(cy(p,d,true));}}
 if(rs==1&&cs==1&&d>=3){int j=find(p,p+d,o[0])-p;bool eq=true;for(int i=0;i<d;i++)eq&=p[(j+i)%d]==o[i];s.r[AGREE].add(eq);}
}
U mix(U x){x^=x>>30;x*=UINT64_C(0xbf58476d1ce4e5b9);x^=x>>27;x*=UINT64_C(0x94d049bb133111eb);return x^(x>>31);}
bool sampled(P p){return (mix((U(uint32_t(p.x))<<32)|uint32_t(p.y))&255)==0;}
int main(int argc,char**argv){try{req(argc==4||argc==5,"member train-tiles train|hold [private-geometry-matches]");ofstream trace;if(auto t=getenv("S4_PRIVATE_CW_TRACE")){trace.open(t);req(bool(trace),"cannot create private trace");}ofstream fam;if(argc==5){fam.open(argv[4]);req(bool(fam),"private geometry matches") ;};bool train=string(argv[3])=="train";req(train||string(argv[3])=="hold","mode");set<Tile> tiles;
 if(!train){ifstream in(argv[2]);int x,y;while(in>>x>>y)tiles.emplace(x,y);req(!tiles.empty(),"discovery tiles missing");}
 int fd=open(argv[1],O_RDONLY);struct stat st;req(fd>=0&&fstat(fd,&st)==0&&st.st_size>=114&&st.st_size<=(1LL<<30),"input file/extent");
 size_t size=st.st_size;void* mapped=mmap(nullptr,size,PROT_READ,MAP_PRIVATE,fd,0);close(fd);req(mapped!=MAP_FAILED,"map input");const B* m=(const B*)mapped;
 int n=u16(&m[112]);req(unsigned(n)==u32(&m[86])&&114+28u*n<=size,"map catalog");U edge_tot=0,vertices=0,heldparcels=0,heldedges=0,heldslots=0,reasons[32]={};vector<pair<int,int>> badparcels;int stride=getenv("S4_VALIDATION_STRIDE")?atoi(getenv("S4_VALIDATION_STRIDE")):1;req(stride>=1,"invalid stride");for(int pi=0;pi<n;pi+=stride){
 const B* cat=&m[114+pi*24];size_t a=u32(cat+16);unsigned len=u16(cat+20),z=u16(cat+22); req(z>0&&len>=46&&a+z<=size,"parcel extent");V raw(len);if(len==z)memcpy(raw.data(),&m[a],z);else{uLongf out=len;req(uncompress(raw.data(),&out,&m[a],z)==Z_OK&&out==len,"zlib");}
 const B* b=raw.data();int pos[12],ct[11];for(int k=0;k<11;k++){pos[k]=u16(b+4*k);ct[k]=u16(b+4*k+2);}
 pos[11]=len;req(pos[0]==46&&is_sorted(pos,pos+12),"ordinary section bounds");req(ct[4]==ct[0]&&pos[5]-pos[4]==10*ct[4]&&pos[6]-pos[5]==14*ct[5],"head/edge extent");
 vector<P> xy=coords(b+pos[0],b+pos[1],ct[0],false),ex=coords(b+pos[2],b+pos[3],ct[2],true);
 int unsupported=-1;
 for(int h=0;h<ct[4];){int degree=b[pos[4]+10*h]&15;if(degree<1||degree>7||h+1+(degree>4)>ct[4]){unsupported=degree;break;} h+=1+(degree>4);}
 if(unsupported<0){
  vector<B> seen(ct[5],0);
  for(int h=0;h<ct[4]&&unsupported<0;){const B* p=b+pos[4]+10*h;int d=p[0]&15;bool wide=d>4;int bits=wide?p[1]:p[0]>>4;
   for(int j=0;j<d;j++){int e=u16(p+(wide?4:2)+2*j),side=bits>>j&1;
    if(e>=ct[5]){unsupported=16;break;}
    const B*q=b+pos[5]+e*14;
    if(u16(q)&(4096<<side)){unsupported=17;break;}
    if(u16(q+6+2*side)!=unsigned(h)){unsupported=18;break;}
    if(seen[e]&(1<<side)){unsupported=19;break;}seen[e]|=1<<side;
   }h+=1+wide;}
  if(unsupported<0)for(int j=0;j<ct[5];j++){unsigned f=u16(b+pos[5]+14*j);if(seen[j]!=(!(f&4096))+2*(!(f&8192))){unsupported=20;break;}}
 }
 if(unsupported>=0){badparcels.emplace_back(pi,unsupported);heldparcels++;heldedges+=ct[5];heldslots+=ct[4];reasons[unsupported]++;continue;}
 vector<E> edges(ct[5]);vector<vector<P>> shapes(ct[5]);edge_tot+=edges.size();int ns=0;const B* sh=b+pos[10];int slen=len-pos[10];req(u16(b+44)==slen,"shape length");
 if(ct[10])req(2*(ct[10]+1)<=slen&&u16(sh)==2*(ct[10]+1)&&u16(sh+2*ct[10])==slen,"shape directory");
 for(int j=0;j<ct[5];j++){const B* q=b+pos[5]+14*j;E&e=edges[j];e.f=u16(q);e.u[0]=u16(q+6);e.u[1]=u16(q+8);P start[2];
 for(int k=0;k<2;k++){auto&v=(e.f&(0x1000<<k))?ex:xy;req(e.u[k]<v.size(),"endpoint slot");start[k]=v[e.u[k]];}
 bool save=argc==5&&(sampled(start[0])||sampled(start[1]));if(save)shapes[j].push_back(start[0]);
 e.chord[0]=sub(start[1],start[0]);e.chord[1]=sub(start[0],start[1]);e.ray[0]=e.chord[0];e.ray[1]=e.chord[1];
 if(e.f&0x8000){req(ns<ct[10],"shape count");int l=u16(sh+2*ns),r=u16(sh+2*ns+2);ns++;req(l<=r&&r<=slen&&(r-l)%4==0,"shape extent");
 P p=start[0],first={0,0},last=sub(p,start[1]);for(;l<r;l+=4){p.x+=i16(sh+l);p.y+=i16(sh+l+2);if(save)shapes[j].push_back(p);if(!nz(first))first=sub(p,start[0]);P delta=sub(p,start[1]);if(nz(delta))last=delta;vertices++;}
 if(nz(first))e.ray[0]=first;e.ray[1]=last;} if(save)shapes[j].push_back(start[1]);
 }
 req(ns==ct[10],"shape references");for(int h=0;h<ct[4];){const B*p=b+pos[4]+10*h;int d=p[0]&15;bool wide=d>4;req(d>=1&&d<=7&&h+1+wide<=ct[4],"head degree and continuation");int bits=wide?p[1]:(p[0]>>4),ar[8],side[8];P ray[8],chord[8];bool shaped=false,foreign=false;int first=wide?4:2;
 for(int k=0;k<d;k++){ar[k]=u16(p+first+2*k);int s=side[k]=(bits>>k)&1;req(ar[k]<ct[5],"arm slot");E&e=edges[ar[k]];
 req(!(e.f&(0x1000<<s))&&e.u[s]==h&&!(e.seen&(1<<s)),"typed incidence");e.seen|=1<<s;
 shaped|=bool(e.f&0x8000);foreign|=bool(e.f&(0x1000<<(1-s)));ray[k]=e.ray[s];chord[k]=e.chord[s];}
 bool tail=any_of(p+first+2*d,p+10*(1+wide),[](B v){return v!=0;});Tile t={ti(xy[h].x),ti(xy[h].y)};
 if(trace.is_open()&&d>=3){int ord[8];if(signorder(ray,d,ord)==1&&!cy(ord,d,true))trace<<pi<<" "<<h<<"\n";}if(argc==5&&sampled(xy[h])){
  fam<<pi<<' '<<h<<' '<<int(p[1])<<' '<<xy[h].x<<','<<xy[h].y;for(int k=0;k<d;k++){auto&path=shapes[ar[k]];req(path.size()>=2,"sampled shape");fam<<' '<<ar[k]<<','<<side[k]<<':';
  for(size_t i=0;i<path.size();i++){auto point=path[side[k]?path.size()-1-i:i];fam<<point.x<<','<<point.y<<';';}}fam<<'\n';}
 if(train)tiles.insert(t);classify(stats[0][d],d,ar,side,p[1],tail,ray,chord,shaped,foreign);
 if(!train&&!tiles.count(t))classify(stats[1][d],d,ar,side,p[1],tail,ray,chord,shaped,foreign);
 if(shaped||foreign)classify(stats[2][d],d,ar,side,p[1],tail,ray,chord,shaped,foreign);
 h+=1+wide;}
 for(auto&e:edges){unsigned char want=(!(e.f&0x1000))+2*(!(e.f&0x2000));req(e.seen==want,"unclaimed local endpoint");}
 }
 if(train){ofstream f(argv[2]);for(auto t:tiles)f<<t.first<<" "<<t.second<<"\n";req(f.good(),"private tile output");}
 cout<<"{\"parcels\":"<<n<<",\"held_parcels\":"<<heldparcels<<",\"held_s4_slots\":"<<heldslots<<",\"held_s5\":"<<heldedges<<",\"first_unqualified_degree_hist\":[";for(int i=0;i<16;i++)cout<<(i?",":"")<<reasons[i];cout<<"],\"withheld_parcels_and_reason\":[";for(size_t i=0;i<badparcels.size();i++)cout<<(i?",":"")<<"["<<badparcels[i].first<<","<<badparcels[i].second<<"]";cout<<"],\"physical_s5\":"<<edge_tot<<",\"interior_vertices\":"<<vertices<<",\"cohorts\":[";
 for(int k=0;k<3;k++){if(k)cout<<",";cout<<"{";for(int d=1;d<=7;d++){if(d>1)cout<<",";Stat&s=stats[k][d];cout<<"\""<<d<<"\":{\"heads\":"<<s.heads<<",\"arms\":"<<s.arms<<",\"any_shaped\":"<<s.shaped<<",\"any_opposite_foreign\":"<<s.external<<",\"any_nonzero_tail\":"<<s.anytail<<",\"repeated_slot\":"<<s.repeat<<",\"equal_ray\":"<<s.eqray<<",\"zero_ray\":"<<s.zero<<",\"byte1_hist\":[";
 for(int i=0;i<256;i++)cout<<(i?",":"")<<s.hist[i];cout<<"],\"tests\":{";for(int i=0;i<GROUPS;i++){if(i)cout<<",";cout<<"\""<<names[i]<<"\":["<<s.r[i].n<<","<<s.r[i].e<<"]";}cout<<"}}";}cout<<"}";}cout<<"]}\n";return 0;}catch(const exception&e){cerr<<e.what()<<"\n";return 2;}}
