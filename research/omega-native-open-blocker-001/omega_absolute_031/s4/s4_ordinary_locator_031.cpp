// Full search for exact target coordinates in S0 AND S2, including external points outside parcel bbox.
// Private output is only a set of candidate physical parcel ordinals; never an edge join or a permission.
#define main previous_s4_entry
#include "s4_science_031.cpp"
#undef main
#include <unordered_set>
U key(P p){return U(uint32_t(p.x))<<32|uint32_t(p.y);}
int main(int argc,char**argv){
 try{req(argc==3,"member private-targets");set<pair<I,I>> pts;ifstream v(argv[2]);I x,y;while(v>>x>>y)pts.emplace(x,y);req(!pts.empty(),"target list");
 unordered_set<U> wanted;for(auto a:pts)wanted.insert(key({a.first,a.second}));
 int fd=open(argv[1],O_RDONLY);struct stat st{};req(fd>=0&&fstat(fd,&st)==0&&st.st_size>=114&&st.st_size<(1LL<<30),"input file extent");
 size_t size=st.st_size;auto map=mmap(nullptr,size,PROT_READ,MAP_PRIVATE,fd,0);close(fd);req(map!=MAP_FAILED,"open map");auto m=(const B*)map;int n=u16(m+112);req(u32(m+86)==unsigned(n)&&114+24u*n<=size,"directory");
 for(int p=0;p<n;p++){const B*c=m+114+24*p;size_t off=u32(c+16);unsigned r=u16(c+20),z=u16(c+22);req(z&&r>=46&&off+z<=size,"parcel extent");V raw(r);
 if(r==z)memcpy(raw.data(),m+off,r);else{uLongf len=r;req(uncompress(raw.data(),&len,m+off,z)==Z_OK&&len==r,"zlib");}
 bool hit=false;for(int s:{0,2}){int a=u16(raw.data()+4*s),b=u16(raw.data()+4*(s+1)),count=u16(raw.data()+4*s+2);req(a>=46&&a<=b&&b<=int(r),"section");for(auto q:coords(raw.data()+a,raw.data()+b,count,s==2))if(wanted.count(key(q)))hit=true;}
 if(hit)cout<<p<<"\n";}munmap(map,size);return 0;}catch(const exception&e){cerr<<e.what()<<"\n";return 2;}}
