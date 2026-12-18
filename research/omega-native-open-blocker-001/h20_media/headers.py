"""Execute the original numerical MP0-header decode tail on pinned buffers."""
import hashlib,json,struct,sys
from pathlib import Path

def run(text,vm,author,original):
    def load(p,digest):
        b=p.read_bytes()
        if hashlib.sha256(b).hexdigest()!=digest:raise ValueError('input revision mismatch')
        return b
    rom=load(text,'91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9')
    load(vm/'s4_field_291.py','9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8')
    sys.path.insert(0,str(vm.resolve()))
    from s4_field_291 import VM, NODE, OUT
    findings=[]
    for label,path,pin in [
      ('author',author,'baf288f76fb7bdcd5da2cd74ac018c1786261e8414c75b3e00301d7a04e2e688'),
      ('BeNeLux',original,'5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a')]:
        b=load(path,pin)
        for kind,wire in [('original_buffer',b[80:94])]+(
                  [('caller_only_control',struct.pack('<IHII',0,6,7766,0))] if label=='BeNeLux' else []):
            v=VM(rom);v.base=0xfd1000
            raw,_=v.run(wire,entry=0x1012602,stop_at=0x101267c,
                        allowed=(0x1012602,0x101267a),abi={'r8':OUT,'r9':NODE},budget=200,output_size=96)
            observed=[struct.unpack_from(fmt,raw,o)[0] for fmt,o in [('<I',80),('<H',84),('<I',88),('<I',92)]]
            assert tuple(observed)==struct.unpack_from('<IHII',wire)
            findings.append(dict(source=label,case=kind,steps=v.steps,wire=[80,84,86,90],object=[80,84,88,92],values=observed))
    return dict(scope='isolated_header_buffer_decode_after_read_no_IO_proof',findings=findings)

if __name__=='__main__':print(json.dumps(run(*(Path(p) for p in sys.argv[1:])),sort_keys=True))
