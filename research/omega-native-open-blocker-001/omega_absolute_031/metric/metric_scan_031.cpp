// Read only ordinary S0/S2/S5/S10 geometry of a separately qualified MP0 member.
// TSV group statistics to STDOUT, licensed sample geometries to private path only.
// Partitioned by stored length, endpoint class, number of interior vertices.
#include <bits/stdc++.h>
#include <zlib.h>
using namespace std; using i64=int64_t; using u8=uint8_t;
struct P{int x,y;}; struct A{ i64 n=0,exact=0,ae=0,sg=0,ge100=0; void add(i64 v){n++;exact+=(v==0);ae+=llabs(v);sg+=v;ge100+=llabs(v)>=100;} };
void req(bool b){if(!b)throw runtime_error("ordinary format extent or cardinality mismatch");}
unsigned u16(const u8*p){return p[0]+256u*p[1];}
unsigned u32(const u8*p){return u16(p)+(u16(p+2)<<16);}
int s16(const u8*p){return int16_t(u16(p));}
const double rad=acos(-1.)/18000000., ft=1200./3937.;
string lenbin(unsigned L){if(L<8192)return "0-8191";if(L<32768)return "8192-32767";if(L<65536)return "32768-65535";if(L<131072)return "65536-131071";if(L<262144)return "131072-262143";return "262144+";}
int main(int ac,char**av)try{
 if(ac!=3){throw runtime_error("use: metric_scan member.MP0 /PRIVATE_DIR/qualifying_rows.tsv");}
 ifstream f(av[1],ios::binary);req(bool(f)); vector<u8> m{istreambuf_iterator<char>(f),{}};req(m.size()>114);
 unsigned np=u32(m.data()+86);req(np>0&&np==u16(m.data()+112)&&114ull+28ull*np<=m.size());ofstream pick(av[2]);req(bool(pick));
 map<string,i64> closed;map<tuple<string,int,string>,array<A,2>> out; vector<pair<size_t,size_t>> extents;vector<u8>b;
 for(unsigned p=0;p<np;p++){
 const u8* cat=m.data()+114+24*p;unsigned pos=u32(cat+16),raw=u16(cat+20),z=u16(cat+22);
 req(pos>=114+24*np&&raw>=46&&z>0&&size_t(pos)+z<=m.size());extents.emplace_back(pos,size_t(pos)+z);b.resize(raw);if(raw==z)memcpy(b.data(),m.data()+pos,raw);else{unsigned long l=raw;req(uncompress(b.data(),&l,m.data()+pos,z)==Z_OK&&l==raw);}
 unsigned at[12],n[11];at[11]=raw;for(int s=0;s<11;s++){at[s]=u16(b.data()+4*s);n[s]=u16(b.data()+4*s+2);req(at[s]<=raw);if(s)req(at[s-1]<=at[s]);}req(at[0]==46&&at[6]-at[5]==14u*n[5]&&at[11]-at[10]==u16(b.data()+44));
 auto points=[&](int s){vector<P> v;unsigned t=at[s];while(t<at[s+1]){req(t+10<=at[s+1]);unsigned k=u16(&b[t]);P a{int32_t(u32(&b[t+2])),int32_t(u32(&b[t+6]))};t+=10;v.push_back(a);req(t+4ull*k<=at[s+1]);while(k--){a.x+=s==0?int(u16(&b[t])):s16(&b[t]);a.y+=s16(&b[t+2]);v.push_back(a);t+=4;}}req(v.size()==n[s]);return v;};auto loc=points(0),ext=points(2);
 unsigned ord=0;const u8*t=b.data()+at[10];if(n[10])req(at[11]-at[10]>=2ull*(1+n[10])&&u16(t)==2ull*(1+n[10])&&u16(t+2*n[10])==at[11]-at[10]);
 for(unsigned e=0;e<n[5];e++){const u8*r=&b[at[5]+14*e];unsigned flags=u16(r),u=u16(r+6),v=u16(r+8),stored=u32(r+10);int dx=!!(flags&0x1000),dy=!!(flags&0x2000);P start=(dx?ext:loc).at(u), end=(dy?ext:loc).at(v);

#ifdef CLOSED_ONLY_031
 if(start.x!=end.x || start.y!=end.y){if(flags&0x8000){req(ord<n[10]);++ord;}continue;}
#endif
 vector<P> line;line.push_back(start);if(flags&0x8000){req(ord<n[10]);unsigned a=u16(t+2*ord),h=u16(t+2*++ord);req(a<=h&&(h-a)%4==0&&h<=at[11]-at[10]);P q=start;for(;a<h;a+=4){q.x+=s16(t+a);q.y+=s16(t+a+2);line.push_back(q);}}line.push_back(end);

#ifdef CLOSED_ONLY_031
 ++closed["coincident_endpoint_rows"];closed["straight_no_interiors"]+=line.size()==2;closed["s10_flag"]+=bool(flags&0x8000);
 closed["no_coordinate_leaves_endpoint"]+=all_of(line.begin(),line.end(),[&](P a){return a.x==start.x && a.y==start.y;});
 closed["same_local_physical_slot"]+=(!dx && !dy && u==v);closed["external_endpoint"]+=dx||dy;closed["nonpositive_word"]+=stored==0;
 ++closed[string("interiors_")+to_string(line.size()-2)]; if(!closed.count("min_word")||stored<closed["min_word"])closed["min_word"]=stored;closed["max_word"]=max(i64(stored),closed["max_word"]);continue;
#endif
 int ni=int(line.size())-2;string vb=ni==0?"0":ni==1?"1":ni<=3?"2-3":ni<=7?"4-7":ni<=15?"8-15":"16+";i64 newv=0,old=0;int minx=INT_MAX,maxx=INT_MIN,miny=INT_MAX,maxy=INT_MIN;
 for(size_t i=1;i<line.size();i++){P a=line[i-1],c=line[i];int x=c.x-a.x,y=c.y-a.y;minx=min(minx,x);maxx=max(maxx,x);miny=min(miny,y);maxy=max(maxy,y);i64 sy=i64(a.y)+c.y,mid=sy>=0?sy/2:(sy-1)/2;
 old+=i64(floor(hypot(x*(29918./8192.)*cos(sy*(rad/2)),y*(29819./8192.))+.5));
 newv+=i64(floor(hypot(x*(6378137.*rad)*cos(mid*rad),y*(6356752.3*rad))/ft+.5));}
 auto &tall=out[{lenbin(stored),dx+dy,vb}];tall[0].add(old-stored);tall[1].add(newv-stored);
 bool el=(maxx-minx>65536||maxy-miny>65536);if(el||stored>=65536){pick<<p<<'\t'<<e<<'\t'<<stored<<'\t'<<dx+dy<<'\t'<<ni<<'\t'<<old<<'\t'<<newv<<'\t'<<el;for(P a:line)pick<<'\t'<<a.x<<','<<a.y;pick<<'\n';}
 }req(ord==n[10]);}
 sort(extents.begin(),extents.end());for(size_t k=1;k<extents.size();k++)req(extents[k-1].second<=extents[k].first);

#ifdef CLOSED_ONLY_031
 for(const auto& [label,value]:closed)cout<<label<<'\t'<<value<<'\n';
#endif
 for(const auto& [k,arr]:out){auto[l,x,v]=k;cout<<l<<'\t'<<x<<'\t'<<v;for(auto a:arr)cout<<'\t'<<a.n<<'\t'<<a.exact<<'\t'<<a.ae<<'\t'<<a.sg<<'\t'<<a.ge100;cout<<'\n';}return 0;
}catch(exception& e){cerr<<e.what()<<'\n';return 1;}
