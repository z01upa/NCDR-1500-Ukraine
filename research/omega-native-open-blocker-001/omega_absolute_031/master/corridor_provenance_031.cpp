// Independent sorted-stream comparison. No OSM identifiers, geometry, private source metadata or paths are output.
#include <osmium/io/pbf_input.hpp>
#include <osmium/io/reader.hpp>
#include <osmium/io/input_iterator.hpp>
#include <osmium/osm.hpp>
#include <array>
#include <algorithm>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <tuple>
using O=osmium::OSMObject;
using I=osmium::io::InputIterator<osmium::io::Reader,O>;
static void verify(bool x){if(!x)throw std::runtime_error("different original object or missing typed reference");}
static auto key(const O& x){return std::make_pair(int(x.type()),x.id());}
static void same(const O&a,const O&b){
 verify(key(a)==key(b)&&a.version()==b.version()&&a.visible()==b.visible()&&a.changeset()==b.changeset()&&a.timestamp()==b.timestamp()&&a.uid()==b.uid()&&!strcmp(a.user(),b.user()));
 verify(std::equal(a.tags().begin(),a.tags().end(),b.tags().begin(),b.tags().end(),[](const auto&x,const auto&y){return !strcmp(x.key(),y.key())&&!strcmp(x.value(),y.value());}));
 if(a.type()==osmium::item_type::node){verify(static_cast<const osmium::Node&>(a).location()==static_cast<const osmium::Node&>(b).location());}
 else if(a.type()==osmium::item_type::way){auto&x=static_cast<const osmium::Way&>(a).nodes();auto&y=static_cast<const osmium::Way&>(b).nodes();verify(std::equal(x.begin(),x.end(),y.begin(),y.end(),[](auto&u,auto&v){return u.ref()==v.ref();}));}
 else {auto&x=static_cast<const osmium::Relation&>(a).members();auto&y=static_cast<const osmium::Relation&>(b).members();verify(std::equal(x.begin(),x.end(),y.begin(),y.end(),[](auto&u,auto&v){return u.type()==v.type()&&u.ref()==v.ref()&&!strcmp(u.role(),v.role());}));}
}
int main(int argc,char**argv){
 if(argc!=3)return 2;osmium::io::Reader r0{argv[1]},r1{argv[2]};I a{r0},b{r1},end;std::array<size_t,4>n{};std::pair<int,osmium::object_id_type>prev{0,0};
 for(;b!=end;++b){while(a!=end&&key(*a)<key(*b))++a;verify(a!=end&&key(*b)>prev);same(*a,*b);n.at(static_cast<int>((*a).type()))++;prev=key(*b);++a;}
 r0.close();r1.close();std::cout<<"{\"nodes\":"<<n[1]<<",\"ways\":"<<n[2]<<",\"relations\":"<<n[3]<<",\"mismatches\":0,\"scope\":\"Each emitted object from the filled neutral envelope found in the source. Exact OSM metadata, tag keys and values in order, coordinates, way-node sequence, and typed ordered relation members and roles. No proof of coverage of unselected objects or road access.\"}\n";
}
