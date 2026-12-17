"""Read-only linkage of authenticated stock producer and polygon receiver."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
with redirect_stdout(StringIO()):
    exec(compile(Path(__file__).with_name('style.py').read_text(),'style.py','exec'))
def navword(a):
    return struct.unpack_from('<I',nt,a-0xfd1000)[0]
def navins(a,expected):
    op=vm.ctx.disassemble(nt[a-0xfd1000:a-0xfd1000+2],a).instructions[0]
    assert op.mnem+' '+op.body==expected
for a,v in [(0x104b104,0x1078180),(0x1078208,0x10d8e14),(0x101c1e4,0x10d8e14),(0x101c3b0,0x10c0978)]:
    assert navword(a)==v
for a,op in [(0x101c276,'mov.l @(0x14,r3),r3'),(0x101c278,'jsr @r3'),(0x101c382,'jsr @r1'),(0x101c384,'mov.l @r9,r5'),(0x10781e8,'mov.l @(0x20,r1),r1'),(0x10781ea,'jsr @r1'),(0x10781ec,'mov r8,r5')]:
    navins(a,op)
assert b'Failed to attach primary surface to render engine #1' in nr[0x10c0978-0x10b4000:][:96]
assert u(0x1393de4+0x14)==0x137e4e4 and u(0x138c358+0x20)==0x1377b38
for a,label in [(0x137e6d8,'CGFXEngine::Create2D'),(0x1377c20,'CGFX2D::Polygon'),(0x1377c2c,'CGFX2D::Polygon() failed: There must at least two points')]:
    assert data[u(a)-0x138c000:].startswith(label.encode('utf-16le'))
ins(0x1377b76,'mov.l @(0x10,r10),r6')
print(json.dumps(dict(scope='STATIC_STOCK_POLYGON_LINKAGE',native_draw_call='010781EA',drawable_receiver_slot='010D8E14',method='CGFX2D::Polygon',vtable_offset=32,window_required_for_stock_initialization=True,live_attachment_proven=False,cid=False),indent=2))
