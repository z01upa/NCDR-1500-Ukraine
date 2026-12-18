"""OEM CDFS directory, window arithmetic and byte-copy leaves. No OEM I/O."""
import hashlib,json,struct,sys
from pathlib import Path

def run(rom, recovery, vm_dir, iso, mp0):
    sha=lambda b: hashlib.sha256(b).hexdigest()
    assert sha((recovery/'recover_modules.py').read_bytes())=='90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b'
    assert sha((vm_dir/'s4_field_291.py').read_bytes())=='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'
    sys.path[:0]=[str(recovery),str(vm_dir)]
    from recover_modules import Image,ce_blocks
    from s4_field_291 import VM,NODE,OUT,STACK
    im=Image(rom)
    assert sha(im.b)=='ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906'
    c=next(x for x in im.meta['rom_candidates'] if x['nummods']==154)
    m=next(x for x in c['modules'] if x['name']=='cdfs.dll')
    bs={}
    for i in range(3):
        vs,rva,ps,dp,real,flags=struct.unpack('<6I',im.read(m['o32_va']+24*i,24))
        b=ce_blocks(im.read(dp,ps))[0] if flags&0x2000 else im.read(dp,min(ps,vs))
        bs[real-0x2000000]=b.ljust(vs,b'\0')
    assert sha(bs[0x871000])=='b0587883ebb45028a9fc535a1d4caa1f9bc83c080b1771cd226e12d86929646d'
    class Cdfs(VM):
        def read(self,a,n):
            for base,b in bs.items():
                if base<=a<=base+len(b)-n:return b[a-base:a-base+n]
            return super().read(a,n)
    def vm():
        v=Cdfs(bs[0x871000]);v.base=0x871000
        return v
    def rd(f,o,n):
        f.seek(o); b=f.read(n); assert len(b)==n
        return b
    def u(b): return int.from_bytes(b,'little')
    def directory(f,lba,n):
        b=rd(f,lba*2048,n); i=0; rows={}; pad=None
        while i<len(b):
            length=b[i]
            if not length:
                if pad is None: pad=b[i:i+34]
                i=(i//2048+1)*2048;continue
            row=b[i:i+length]; e=u(row[2:6]); size=u(row[10:14])
            assert e==int.from_bytes(row[6:10],'big') and size==int.from_bytes(row[14:18],'big')
            rows[row[33:33+row[32]]]=(e,size,row);i+=length
        return rows,pad
    dirs=[]; cases=[]
    with iso.open('rb') as disc,mp0.open('rb') as f:
        assert hashlib.file_digest(disc,'sha256').hexdigest()=='0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd'
        assert hashlib.file_digest(f,'sha256').hexdigest()=='5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a'
        pvd=rd(disc,16*2048,2048);assert pvd[:7]==b'\x01CD001\x01'
        root,_=directory(disc,u(pvd[158:162]),u(pvd[166:170]))
        db,pad=directory(disc,*root[b'DB'][:2])
        member,extent,_=db[b'BNLZ.MP0']
        assert (member,extent)==(68685,mp0.stat().st_size)
        for name,(lba,n,row) in [(x,db[x]) for x in (b'BNLZ.MP0',b'ZONE.CFG')]+[(b'',(0,0,pad))]:
            v=vm();v.run(row,entry=0x873008,abi={'r5':NODE,'r6':OUT},allowed=(0x873008,0x8730ec),budget=500)
            ret=v.regs()['r0']
            assert (ret,v.steps)==((len(row),232) if name else (0,17))
            assert v.read(OUT,len(name)*2+2)==name.decode('ascii').encode('utf-16le')+b'\0\0'
            dirs.append([name.decode(),lba,n,ret,v.steps])
        o,_,s=struct.unpack('<IHH',rd(f,130+24*3919,8))
        pos,win,cnt=0x16000000,0x16100000,0x16200000
        for label,off,size in (('parcel3919',o,s),('sector_end',o//2048*2048+2047,1),('eof',extent,1),('tail',extent-5,12)):
            def setup(v):
                v.put(pos,struct.pack('<I',off));v.put(STACK+0x44,struct.pack('<I',size))
            v=vm();v.run(b'',entry=0x874422,stop_at=0x874446,abi={'r13':pos,'r9':member},allowed=(0x874422,0x874444),setup=setup,budget=64)
            r=v.regs();start,count,allocation=r['r10'],r['r9'],r['r8']
            assert (start,count,allocation)==(member+off//2048,(off+size)//2048-off//2048+1,count*2048) and v.steps==19
            sectors=rd(disc,start*2048,allocation);f.seek(off);direct=f.read(size)
            crop=off%2048; end=extent-(start-member)*2048
            def copy_setup(v):
                v.put(win,sectors);v.put(cnt,b'\0'*4)
                v.put(STACK+0x14,struct.pack('<I',win));v.put(STACK+0x40,struct.pack('<I',OUT))
            w=vm();got,_=w.run(b'',entry=0x874490,stop_at=0x8744b8,
              abi={'r4':crop,'r5':crop,'r6':end,'r7':size,'r12':cnt},
              setup=copy_setup,allowed=(0x874490,0x8744b6),budget=3000,output_size=size)
            consumed=u(w.read(cnt,4))
            assert got[:consumed]==direct and consumed==len(direct) and not any(got[consumed:])
            cases.append([label,off,size,start,count,consumed,sha(got[:consumed]),v.steps,w.steps])
    return dict(scope='stock leaves, host supplies authentic sector bytes',dirs=dirs,cases=cases)
if __name__=='__main__':print(json.dumps(run(*(Path(p).resolve() for p in sys.argv[1:])),sort_keys=True))
