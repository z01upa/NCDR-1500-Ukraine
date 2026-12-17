"""Independent readback of this restricted profile; needs author source plan."""
from struct import unpack_from
from collections import defaultdict
import zlib

def need(ok):
    if not ok:raise ValueError('POI readback mismatch')

def verify(raw,bounds,step,points,counts,selection):
    magic,page,length,maximum=unpack_from('<4sIII',raw)
    need(magic==b'zip\1' and page==3072 and 0<length<=64*1024*1024)
    n=(length+3071)//3072
    starts=unpack_from('<%dI'%(n+1),raw,16)
    need(starts[0]==20+n*4 and starts[-1]==len(raw))
    data=bytearray()
    need(max(y-x for x,y in zip(starts,starts[1:]))==maximum)
    for x,y in zip(starts,starts[1:]):
        need(x<y<=len(raw))
        dec=zlib.decompressobj()
        part=dec.decompress(raw[x:y],3073)
        need(dec.eof and not dec.unused_data and len(part)==min(3072,length-len(data)))
        data+=part
    need(data[:94]==b'SIEMENS'.ljust(48,b'\0')+b'LAB.PDX'.ljust(36,b'\0')+b'\x1a'+bytes(9))
    h=unpack_from('>6i10I',data,94)
    left,bottom,right,top=bounds
    width,height=right-left,top-bottom
    dx,dy=step
    expected=defaultdict(list)
    stride=1+(height-1)//dy
    need(bool(selection))
    seen=set()
    for i in selection:
        need(type(i) is int and 0<=i<len(points) and i not in seen)
        seen.add(i)
        p=points[i]
        expected[(p.x-left)//dx*stride+(p.y-bottom)//dy].append(p)
    need(h[:8]==(*bounds,width,height,1,158) and h[8:11]==(len(counts),211,len(points)))
    need(h[12]==len(expected) and h[14]==len(selection) and data[158:170]==b'LAB LIBRARY\0')
    need(unpack_from('>10IB',data,170)==(8231,len(points),len(counts),0,dx,dy,1+(width-1)//dx,stride,len(expected),0,2))
    groups=[];i=0;previous_high=-1
    for count in counts:
        need(type(count) is int and 0<count<=len(points)-i)
        bucket=points[i:i+count];i+=count
        low=min(r.city_key for r in bucket)
        need(low>previous_high)
        previous_high=max(r.city_key for r in bucket)
        groups.append((low,bucket))
    need(i==len(points))
    def string(pos):
        end=data.index(0,pos)
        return bytes(data[pos:end]),end+1
    for groups_,start,base,end in ((groups,h[9],h[11],h[13]),(sorted(expected.items()),h[13],h[15],length)):
        need(base==start+12*len(groups_))
        pos=base
        for k,bucket in groups_:
            need(unpack_from('>III',data,start)==(k,len(bucket),pos-base));start+=12
            for item in bucket:
                name,pos=string(pos);addr,pos=string(pos)
                number,city=unpack_from('>II',data,pos);pos+=8
                town,pos=string(pos);phone,pos=string(pos)
                need((name,addr,number,city,town,phone,*unpack_from('>iiIII',data,pos))==tuple(item))
                pos+=20
        need(pos==end)
