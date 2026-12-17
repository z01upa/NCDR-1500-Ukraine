import subprocess,sys,tempfile,unittest,hashlib,json,os
from pathlib import Path
from unittest.mock import patch
import gate
from gate import stage,load,PINS
SOURCE=Path(os.environ['SOURCE'])
class Tests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name);self.q=self.root/'a.LAB_ONLY';stage(SOURCE,self.q)
    def test_repeat_and_block_release(self):
        p=self.root/'b.LAB_ONLY'
        command=[sys.executable,'-B',str(Path(__file__).with_name('gate.py'))]
        stage_result=subprocess.run(command+['stage',str(SOURCE),str(p)],capture_output=True)
        self.assertEqual(stage_result.returncode,0,stage_result.stderr)
        self.assertEqual(load(p),load(self.q))
        for mode,code in [('verify',0),('release',3)]:
            x=subprocess.run([sys.executable,'-B',str(Path(__file__).with_name('gate.py')),mode,str(p)],capture_output=True)
            self.assertEqual(x.returncode,code)
            m=json.loads(x.stdout);self.assertEqual((m['release'],m['staged'],len(m['missing'])),('NO_GO',3,9))
    def test_rehash_forgery(self):
        m=self.q/'SINGLE_REVISION.json';d=json.loads(m.read_bytes())
        data=b'changed';(self.q/'CTY.lab').write_bytes(data)
        d['resources']['CTY']['sha256']=hashlib.sha256(data).hexdigest()
        d['release']='GO';m.write_text(json.dumps(d))
        with self.assertRaises(ValueError):load(self.q)
    def test_every_byte_source(self):
        for k in PINS:
            p=self.q/k;old=p.read_bytes()
            p.write_bytes(old[:-1]+bytes([old[-1]^1]))
            with self.assertRaises(ValueError):load(self.q)
            p.write_bytes(old)
    def test_extra(self):
        (self.q/'ZONE.CFG').write_text('activated')
        with self.assertRaises(ValueError):load(self.q)
    def test_link(self):
        f=self.q/'CTY.lab';f.unlink();f.symlink_to(SOURCE/f.name)
        with self.assertRaises(OSError):load(self.q)
    def test_no_overwrite(self):
        with self.assertRaises(ValueError):stage(SOURCE,self.q)
    def test_competitor_empty_directory_is_not_replaced(self):
        target=self.root/'race.LAB_ONLY'
        native_publish=gate.publish_exclusive
        competitor={}
        def compete_then_publish(source,dest):
            dest.mkdir()
            competitor['inode']=dest.stat().st_ino
            native_publish(source,dest)
        with patch.object(gate,'publish_exclusive',side_effect=compete_then_publish):
            with self.assertRaises(FileExistsError):
                stage(SOURCE,target)
        self.assertEqual(target.stat().st_ino,competitor['inode'])
        self.assertEqual(list(target.iterdir()),[])
        self.assertEqual(set(self.root.iterdir()),{self.q,target})
if __name__=='__main__':unittest.main()
