"""Bounded stock polygon winding and original writes to explicit RGB565 RAM.

Uses the prior untouched DDI/COREDLL leaf harness and independent winding
oracle. Accepts original larger rings; never supplies an Atlas/GWES object.
"""
import struct

from atlas_pipeline_010 import hx, need

MAX_CONTOUR = 96

def polygon(shared, lines, points, plane, ink):
    m,r = lines.g,lines.r
    W,H,pitch = shared.W,shared.H,shared.PITCH
    fixed = tuple((x*16,y*16) for x,y in points)
    need(3<=len(points)<=MAX_CONTOUR and len(plane)==pitch*H and 0<=ink<=0xffff
         and all(-1600<=v<=3000 for p in fixed for v in p),
         "bounded fixed-point polygon extent")
    edges = tuple(zip(fixed,fixed[1:]+fixed[:1],strict=True))
    ctx = struct.pack("<8I",m.EDGES,0,0,0,len(edges)+1,0,0,0)
    body = b"\xb6"*(52*(len(edges)+1))
    steps = 0
    for (x,y),(x2,y2) in edges:
        def setup(v):
            v.put(m.CTX,ctx)
            v.put(m.EDGES,body)
            v.put(r.stack+16,struct.pack("<i",y2))
        r.call(dict(r4=m.CTX,r5=x,r6=y,r7=x2),m.EDGE[0],m.EDGE,setup,
               ((m.CTX,m.CTX+len(ctx)),(m.EDGES,m.EDGES+len(body))),
               extra=(m.MATH,(0x1FBF638,0x1FBF6EC),(0x1FC3B60,0x1FC3C40)))
        ctx,body = r.vm.read(m.CTX,len(ctx)),r.vm.read(m.EDGES,len(body))
        steps += r.vm.steps
    active = struct.unpack_from("<I",ctx,20)[0]
    need(active == sum((min(y,yy)+15)//16 < (max(y,yy)+15)//16
                       for (_,y),(_,yy) in edges), "stock active edge count mismatch")
    args = bytearray(72)
    for off,word in ((4,m.DST),(32,ink),(40,0xF0F0)):
        struct.pack_into("<I",args,off,word)
    def selector(v):
        v.put(m.DST,struct.pack("<4I",0,m.PIX,pitch,4))
        v.put(m.PARMS,args)
    r.call(dict(r4=m.PARMS),m.PICK[0],m.PICK,selector,((m.PARMS,m.PARMS+4),))
    selected, = struct.unpack("<I",r.vm.read(m.PARMS,4))
    need(selected==m.FILL[0],"non-RGB565 DDI polygon selector")
    struct.pack_into("<I",args,0,selected)
    def raster(v):
        selector(v)
        v.put(m.CTX,ctx)
        v.put(m.EDGES,body)
        v.put(m.CLIP,struct.pack("<4i",*shared.CLIP))
        v.put(m.PIX-len(shared.GUARD),shared.GUARD+plane+shared.GUARD)
    stores = r.call(dict(r4=m.CTX,r5=m.PARMS,r6=m.CLIP,r7=0),m.SCAN[0],m.SCAN,raster,
                    ((m.CTX,m.CTX+len(ctx)),(m.EDGES,m.EDGES+len(body)),
                     (m.PARMS+20,m.PARMS+24),(m.PIX,m.PIX+len(plane))),
                    extra=(m.FILL,), watches=((m.PIX,m.PIX+len(plane),"real RGB565"),),
                    budget=180000)
    expected = bytearray(plane)
    positions = []
    for s in stores:
        where=s["addr"]-m.PIX
        y,xx=divmod(where,pitch)
        need(0<=y<H and 0<=xx<2*W and xx%2==0 and s["size"]==2 and s["value"]==ink
             and s["before"]==struct.unpack_from("<H",expected,where)[0],
             "stock write outside RGB565 plane or multiply reported")
        struct.pack_into("<H",expected,where,ink)
        positions.append((xx//2,y))
    need(positions==sorted(m.oracle((fixed,),shared.CLIP),key=lambda p:(p[1],p[0])),
         "independent winding coverage does not match native store sequence")
    got=r.vm.read(m.PIX,len(plane))
    g=len(shared.GUARD)
    need(got==expected and r.vm.read(m.PIX-g,g)==r.vm.read(m.PIX+len(plane),g)==shared.GUARD,
         "full stride data/guard changed unexpectedly")
    return got,dict(stock_edge_steps=steps,stock_scan_steps=r.vm.steps,active_edges=active,
                    pixel_stores=len(positions),plane_sha256=hx(got))
