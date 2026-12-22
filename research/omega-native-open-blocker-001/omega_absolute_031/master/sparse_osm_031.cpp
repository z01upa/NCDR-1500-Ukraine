// Sparse, pin-checked by caller, neutral OSM profile. No route finding, no OEM target.
#include <osmium/io/pbf_input.hpp>
#include <osmium/io/pbf_output.hpp>
#include <osmium/io/reader.hpp>
#include <osmium/io/writer.hpp>
#include <osmium/visitor.hpp>
#include <osmium/handler.hpp>
#include <fstream>
#include <vector>
#include <algorithm>
#include <unordered_set>
#include <string>
#include <stdexcept>
#include <iostream>
using Set=std::unordered_set<long long>;using P=std::pair<long long,long long>;
struct Profile:osmium::handler::Handler{
 int pass=0;Set mask,ways,initial,nodes,relations;std::vector<P> ring;osmium::io::Writer *writer=nullptr;
 long long held_nested_or_large=0,wn=0,ww=0,wr=0;
 bool contains(P q){
  if(q.first<332800000||q.first>363700000||q.second<478400000||q.second>500800000)return false;
  for(size_t i=1;i<ring.size();i++){P a=ring[i-1],b=ring[i];
    if((b.first-a.first)*(q.second-a.second)-(b.second-a.second)*(q.first-a.first)<0)return false;
  }return true;
 }
 void node(const osmium::Node& n){if(pass==1){if(n.location().valid()&&contains({n.location().x(),n.location().y()}))mask.insert(n.id());}else if(pass==3&&nodes.count(n.id())){(*writer)(n);wn++;}}
 void way(const osmium::Way& w){
  if(pass==1){if(!w.tags().get_value_by_key("highway"))return;bool in=false;for(auto&v:w.nodes())if(mask.count(v.ref())){in=true;break;}if(!in)return;
   ways.insert(w.id());initial.insert(w.id());for(auto&v:w.nodes())nodes.insert(v.ref());
  }else if(pass==2){if(ways.count(w.id())&&!initial.count(w.id()))for(auto&v:w.nodes())nodes.insert(v.ref());}
  else if(ways.count(w.id())){(*writer)(w);ww++;}
 }
 void relation(const osmium::Relation&r){
  if(pass==3){if(relations.count(r.id())){(*writer)(r);wr++;}return;} if(pass!=1||std::string(r.tags().get_value_by_key("type",""))!="restriction")return;
  bool touched=false,nested=false;
  for(auto&m:r.members()){if(m.type()==osmium::item_type::way&&initial.count(m.ref()))touched=true;if(m.type()==osmium::item_type::relation)nested=true;}
  if(!touched)return; if(nested||r.members().size()>2000){held_nested_or_large++;return;}relations.insert(r.id());
  for(auto&m:r.members()){if(m.type()==osmium::item_type::node)nodes.insert(m.ref());if(m.type()==osmium::item_type::way)ways.insert(m.ref());}
 }
};
int main(int argc,char**argv){if(argc!=5)return 2;std::ifstream mask(argv[2]);Profile p;long long x,y;while(mask>>x>>y)p.ring.emplace_back(x,y);
 if(p.ring.size()<4||p.ring.front()!=p.ring.back())throw std::runtime_error("mask extent");
 namespace e=osmium::osm_entity_bits;
 for(int phase=1;phase<=3;phase++){p.pass=phase;
  osmium::io::Reader in{argv[1],phase==2?e::way:(e::node|e::way|e::relation)};
  if(phase==3){osmium::io::Header h;h.set("generator","OMEGA031-neutral-sparse");osmium::io::Writer output{argv[3],h};p.writer=&output;osmium::apply(in,p);output.close();}
  else osmium::apply(in,p);
  in.close();if(phase==1){Set empty;p.mask.swap(empty);}
 }
 std::ofstream s(argv[4]);s<<"{\"seed_road_ways\":"<<p.initial.size()<<",\"selected_ways\":"<<p.ways.size()<<",\"selected_nodes\":"<<p.nodes.size()<<",\"selected_restrictions\":"<<p.relations.size()<<",\"held_nested_or_large_relations\":"<<p.held_nested_or_large<<",\"written_nodes\":"<<p.wn<<",\"written_ways\":"<<p.ww<<",\"written_relations\":"<<p.wr<<"}\n";
}
