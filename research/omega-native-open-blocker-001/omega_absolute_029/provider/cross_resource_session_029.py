"""Read qualified LAB search tries, names, named MP0 incidences and FEA witnesses in one host session.
No original media, original edition identities, release operation, route permission or native execution.
"""
from collections import Counter, defaultdict
from contextlib import ExitStack
import argparse, hashlib, json, struct, sys
from pathlib import Path

D=Path("research/omega-native-open-blocker-001")
KINDS={"CT":20,"CL":19,"RT":22,"RL":21,"RD":4,"CTY":3}
PINS={"resource_provider_028.py":"508adfa4bd924cb0109b6caad610cd7bb33e46b44e4da4fee33554139de75332",
      "container_reader_028.py":"d7399228e15da35cf95ef47f12fc6407e771422be2aeab449076e9559265d09d"}
def need(ok,why):
    if not ok: raise ValueError(why)
def modules(base):
    root=Path(base).resolve()/D/"omega_absolute_028/provider"
    for name,h in PINS.items():need(hashlib.sha256((root/name).read_bytes()).hexdigest()==h,"baseline changed: "+name)
    sys.path.insert(0,str(root))
    try:
        import resource_provider_028 as prov, container_reader_028 as reader
        need(all(Path(m.__file__).resolve().parent==root for m in (prov,reader)),"foreign dependency")
        return prov,reader
    finally:sys.path.pop(0)
def at(f,p,n):
    need(p>=0 and n>=0,"negative extent");f.seek(p);b=f.read(n);need(len(b)==n,"incomplete physical/logical extent");return b
def term(b):
    b,_,tail=b.partition(b'\0');need(b and b.isascii() and not any(tail),"bad search term");return b
def h(b): return hashlib.sha256(b).hexdigest()
class CrossResourceSession:
    """Open over existing O28 Provider. Not an authorization, filesystem emulator or release tool."""
    def __init__(self,base,provider):
        self.provider=provider;_,self.read=modules(base);self.stack=ExitStack()
        self.files={}; self.count={};self.size={};self.pages=None
        try:
            prefix=None
            for k,kind in KINDS.items():
                q=provider.qualify(k,provider.bundle.bind(k).sha256)
                f=self.stack.enter_context(provider.open_member(q) if k=="RD" else provider.open_zip1(k,expected_sha256=q.sha256))
                head=at(f,0,94);t,n,s=struct.unpack_from("<HII",head,84);f.seek(0,2)
                need(t==kind and s==f.tell() and f.read(1)==b"" and (n==0 if k=="RT" else n>0),"bad civic role, count or logical EOF: "+k)
                need(prefix is None or head[:84]==prefix,"mixed civic edition");prefix=head[:84]
                self.files[k]=f;self.count[k]=n;self.size[k]=s
            for k,w in {"CT":14,"CL":44,"RL":61,"RD":60,"CTY":178}.items():
                need(94+w*self.count[k]==self.size[k],"civic row count/extent "+k)
            need(self.count["RD"]==self.count["RL"],"incomplete RL domain")
            self.layout=provider.bundle.layout;self.prefix=prefix
            need(prefix[:16]==b"LAB NON_DRIVABLE" and prefix[48:64].rstrip(b"\0")==("LAYOUT "+self.layout).encode(),"edition label or layout")
            self.literal_typ=False
            if 'TYP' in provider.bundle.keys():
                cap=provider.bundle.bind('TYP')
                with provider.open_zip1('TYP',expected_sha256=cap.sha256) as tf:
                    wire=at(tf,0,148)
                    need(wire[:84]==prefix and struct.unpack_from('<HII',wire,84)==(1,1,148) and not any(wire[94:]) and tf.read(1)==b"","foreign or unsupported TYP literal dictionary")
                self.literal_typ=True
            self.mp=None; self.fea=None; self.grids=None
            if "MP0" in provider.bundle.keys():
                m=provider.bundle.bind("MP0")
                need(prefix[32:48].rstrip(b"\0")==("G"+m.sha256[:13]).encode(),"unbound MP0 generation")
                self.mp=provider.open_mp0("MP0",expected_sha256=m.sha256,rd_count=self.count["RD"])
            if "FEA" in provider.bundle.keys():
                m=provider.bundle.bind("FEA");self.fea=provider.open_fea("FEA",expected_sha256=m.sha256)
                with provider.open_member("FEA",m.sha256) as gf:self.grids=[struct.unpack(">8i",at(gf,100+76*i,32)) for i in range(4)]
        except BaseException:self.close();raise
    def close(self):self.stack.close()
    def __enter__(self):return self
    def __exit__(self,*args):self.close()
    def _walk(self,k,base,nrows,total,key):
        """Follow only the requested trie branch. Verify child partitions; no catalogue scan."""
        f=self.files[k];need(0<nrows and base>=94 and base+14*nrows<=self.size[k],"trie extent")
        i=0;depth=0; window=(0,total);expected=42
        for _ in range(len(key)+2):
            tag,j,children,lo,num=struct.unpack("<BIBII",at(f,base+14*i,14))
            need(tag==expected and (lo,num)==window and num>=1,"broken trie node")
            if not children:
                need(j==0 and num==1,"noncanonical trie leaf");return lo
            need(i<j and j+children<=nrows and depth<=len(key),"invalid child directory")
            letter=key[depth] if depth<len(key) else 0
            after=lo;prev=-1;hit=None
            for p,(ch,_,cn,cl,cm) in enumerate(struct.iter_unpack("<BIBII",at(f,base+14*j,14*children))):
                need(ch>prev and cm>0 and cl==after and cl+cm<=lo+num and (ch!=0 or cn==0),"child span/gap/order")
                if ch==letter:hit=(j+p,(cl,cm))
                after+=cm;prev=ch
            need(after==lo+num,"incomplete child partition")
            if hit is None:return None
            i,window=hit;expected=letter;depth+=bool(letter)
        raise ValueError("unbounded trie walk")
    def civic(self,city,street):
        c=city.strip().upper().encode("ascii");s=street.strip().upper().encode("ascii")
        need(c and s and max(len(c),len(s))<=45 and b'\0' not in c+s,"bad query")
        ix=self._walk("CT",94,self.count["CT"],self.count["CL"],c)
        if ix is None:return None
        cid,cname,off=struct.unpack("<I36sI",at(self.files["CL"],94+44*ix,44))
        # Prefix-compressed terminal may have a nonmatching suffix. This is a miss, not a fallback guess.
        if term(cname)!=c:return None
        need(cid<self.count["CTY"],"CL foreign city")
        owner,pad,display,tail=struct.unpack("<I30s76s68s",at(self.files["CTY"],94+178*cid,178))
        need(owner==cid and term(display)==c and not any(pad+tail),"CTY mismatch")
        rt=94+off;lo,hi,n=struct.unpack("<3I",at(self.files["RT"],rt,12))
        need(lo<=hi<self.count["RL"],"RT target group outside RL")
        ix2=self._walk("RT",rt+12,n,hi-lo+1,s)
        if ix2 is None:return None
        rid,pad,name,tail=struct.unpack("<I3s46s8s",at(self.files["RL"],94+61*(lo+ix2),61))
        if term(name)!=s:return None
        need(not any(pad+tail) and rid<self.count["RD"],"bad RL reference/padding")
        o,suf,*v=struct.unpack("<II4i36s",at(self.files["RD"],94+60*rid,60))
        need(o==cid and suf==0 and term(v[-1])==s,"RL/RD physical name, suffix or owner mismatch")
        return dict(city=city.upper(),street=street.upper(),cl_slot=ix,cty=cid,rt_offset=off,rl_slot=lo+ix2,rd=rid,rd_bbox=list(v[:4]))
    def _directory(self):
        if self.pages is not None:return
        p=defaultdict(list)
        for pi in range(len(self.mp.rows)):
            seen={rd for _,_,rd in self.mp.records(pi,7)}
            for rd in seen:p[rd].append(pi)
        self.pages=p # Only page ordinals, never coordinates, names, edges or FEA data.
    def _cell(self,level,x,y):
        ox,oy,ex,ey,dx,dy,w,n=self.grids[level];need(ox<=x<=ex and oy<=y<=ey,"FEA grid excludes physical anchor")
        return (x-ox)//dx + w*((y-oy)//dy)
    def _graphics(self,edges,name):
        want=Counter(tuple(e["ends"][0]+e["ends"][1]) for e in edges)
        buckets=defaultdict(set)
        for shape in want:buckets[self._cell(0,*shape[:2])].add(shape)
        found=Counter();refs=[]
        for cell,shapes in sorted(buckets.items()):
            data=self.fea.cell(0,cell);nr=self.fea.layers[0][cell][-1];need(len(data)==30*nr,"unexpected level 0 wire format")
            for ord,row in enumerate(struct.iter_unpack(">BBHiiiBBiihh",data)):
                typ,flag,sub,n,x,y,mask,end,u,v,dx,dy=row
                need((typ,flag,sub,n,mask,end)==(20,0,0,2,1,0) and (x,y)==(u,v) and self._cell(0,x,y)==cell,"bad FEA stroke owner")
                z=(x,y,x+dx,y+dy)
                if z in shapes:found[z]+=1;refs.append([0,cell,ord,*z])
        need(all(found[z]>=n for z,n in want.items()),"FEA does not cover named S5 geometry/multiplicity")
        shape=min(want);anchor=shape[:2];cell=self._cell(1,*anchor)
        data=self.fea.cell(1,cell);nr=self.fea.layers[1][cell][-1];i=0;labels=[]
        for ord in range(nr):
            need(i+17<len(data),"truncated FEA label")
            t,fl,sub,count,x,y,mask=struct.unpack_from(">BBHiiiB",data,i);i+=17
            end=data.find(b'\0',i,min(len(data),i+35));need(end>i and end+17<=len(data),"bad FEA label length")
            txt=data[i:end];bound=struct.unpack_from(">4i",data,end+1);i=end+17
            need((t,fl,sub,count,mask)==(195,7,0,2,1) and bound==(x,y,x,y) and self._cell(1,x,y)==cell,"FEA label ownership or repeated anchors")
            if (x,y)==anchor and txt==name:labels.append([1,cell,ord,x,y])
        need(i==len(data) and labels,"missing exact endpoint/name witness in physical FEA")
        return dict(geometry_witnesses=refs,label_witnesses=labels,
                    interpretation="Geometric witnesses only. Coincident FEA records do not establish unique road ownership.")
    def find(self,city,street):
        hit=self.civic(city,street)
        result=dict(scope="HOST_LAB_ONLY",edition_pin=self.provider.pin,match=hit,native=False,permissions=0,real_s8=0,typ_empty_suffix_checked=self.literal_typ)
        if hit is None:return result
        if self.mp is None:result["graph_status"]="HELD_NO_COMPLETE_MP0";return result
        self._directory();edges=[]
        rd=hit["rd"];coords=self.read.coords
        for pi in self.pages.get(rd,()):
            b=self.mp.page(pi);off,cnt=self.read.split_page(b);local=coords(b[off[0]:off[1]],cnt[0],True);far=coords(b[off[2]:off[3]],cnt[2],False)
            for o,(slot,tag,read_rd) in enumerate(struct.iter_unpack("<HBI",b[off[7]:off[8]])):
                if read_rd!=rd:continue
                flags,a,w,length=struct.unpack_from("<H4xHHI",b,off[5]+14*slot)
                points=[list((far if flags & (4096<<k) else local)[j]) for k,j in enumerate((a,w))]
                edges.append(dict(parcel=pi,s7=o,s5=slot,stored_length=length,locality=["S2" if flags & (4096<<k) else "S0" for k in (0,1)],slots=[a,w],ends=points))
        need(edges,"RD lacks physical S7");xx,yy=zip(*(p for e in edges for p in e["ends"]))
        need(hit["rd_bbox"]==[min(xx),min(yy),max(xx)-min(xx),max(yy)-min(yy)],"RD envelope differs from actual named S5")
        result["edges"]=edges
        if self.fea:result["fea"]=self._graphics(edges,hit["street"].encode("ascii"))
        else:result["fea_status"]="HELD_NO_FEA"
        return result
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for a in ("base","bundle","pin","city","street"):p.add_argument(a)
    a=p.parse_args();prov,_=modules(a.base)
    with prov.baseline(a.base).Bundle(a.base,a.bundle,a.pin) as b,CrossResourceSession(a.base,prov.Provider(b)) as s:
        print(json.dumps(s.find(a.city,a.street),sort_keys=True))
if __name__=="__main__":main()
