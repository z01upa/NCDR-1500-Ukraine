"""Hard-kill a writer after durable partial output; verify ownership and previous generation."""
import contextlib, multiprocessing, os, signal, tempfile, time, unittest
from pathlib import Path
from unittest import mock
import map_factory_023 as M
from stream_store_023 import Store
from test_stream_factory_023 import XML,meta

def paused_writer(s,p,m,notice):
    original=Path.open
    class Delay:
        def __init__(self,f):self.f=f
        def __getattr__(self,k):return getattr(self.f,k)
        def __enter__(self):return self
        def __exit__(self,*args):self.f.close()
        def write(self,b):
            n=self.f.write(b);self.f.flush();os.fsync(self.f.fileno())
            notice.send(n)
            while True:time.sleep(60)
    def opened(path,mode="r",*a,**k):
        f=original(path,mode,*a,**k)
        return Delay(f) if path.name=="raw" and mode=="xb" else f
    with mock.patch.object(Path,"open",new=opened):
        M.publish(s,p,m,block=4096,reserve=0)

class MidWriteCrash(unittest.TestCase):
    def test_sigkill_during_source_write(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve(); s=root/"crash.SOURCE.NON_DRIVABLE";p=root/"sample.osm";p.write_bytes(XML)
            old=M.publish(s,p,meta(p),reserve=0)["generation"]
            p.write_bytes(XML[:-6]+b"<!--"+b"p"*65536+b"--></osm>")
            ctx=multiprocessing.get_context("spawn");read,write=ctx.Pipe(duplex=False)
            child=ctx.Process(target=paused_writer,args=(s,p,meta(p),write));child.start()
            try:
                self.assertTrue(read.poll(10),"child never made a partial durable write")
                self.assertEqual(read.recv(),4096)
            finally:
                child.kill(); child.join(10);read.close();write.close()
            self.assertEqual(child.exitcode,-signal.SIGKILL)
            self.assertEqual([f.stat().st_size for f in (s/"staging").glob("tx-*/raw")],[4096])
            self.assertEqual(M.verify(s)["generation"],old)
            self.assertEqual(len(Store(s).recover(True)["orphan_transactions"]),1)
            self.assertNotEqual(M.publish(s,p,meta(p),reserve=0)["generation"],old)
if __name__=="__main__":unittest.main()

