"""Build restricted FEA level frames; validate outer stock layout, not CID."""
from struct import unpack_from
from cell_storage import emit_cells
from composition import verify_feature
from fea_records import records

def emit_level(cells,start,level,grid):
    x,y,dx,dy,nx,ny=grid
    if level not in range(4) or min(dx,dy,nx,ny)<=0 or len(cells)!=nx*ny:
        raise ValueError('shape or level')
    for i,c in enumerate(cells):
        u=x+i%nx*dx; v=y+i//nx*dy
        for _,_,feature in records(c.plain,c.record_count):
            verify_feature(level,(u,v,u+dx,v+dy),feature)
    rows,payload=emit_cells(cells,start+10*(nx*ny+1))
    return rows+bytes(6)+payload

def validate(d):
    if len(d)<404:raise ValueError('truncated header')
    start=404
    scales=[]
    for l in range(4):
        x,y,u,v,dx,dy,nx,ny,_,n,*rest=unpack_from('>19i',d,100+l*76)
        if min(dx,dy,nx,ny)<=0 or not 1<=n<=4 or rest[-1]!=start:
            raise ValueError('layout')
        if not ((nx-1)*dx<u-x<=nx*dx and (ny-1)*dy<v-y<=ny*dy):
            raise ValueError('grid size')
        scales.extend(rest[:n])
        terminal=start+10*nx*ny
        if terminal+10>len(d) or unpack_from('>I',d,start)[0]!=terminal+10:
            raise ValueError('first cell')
        start,b,c=unpack_from('>IIH',d,terminal)
        if b or c or not terminal+10<=start<=len(d):raise ValueError('sentinel')
    if start!=len(d) or scales!=sorted(set(scales)):raise ValueError('tail or scales')
    return scales

if __name__=='__main__':
    import hashlib,json,sys
    from pathlib import Path
    result={}
    for p in map(Path,sys.argv[1:]):
        d=p.read_bytes()
        result[p.name]={'sha256':hashlib.sha256(d).hexdigest(),'scale_keys':validate(d),'scope':'OUTER_LEVEL_FRAMES_ONLY'}
    print(json.dumps(result,indent=2,sort_keys=True))
