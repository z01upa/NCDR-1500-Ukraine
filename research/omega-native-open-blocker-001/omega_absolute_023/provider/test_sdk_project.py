"""Format-only test templates; no OEM response, system headers, PE or imports."""
from pathlib import Path
import json
import os
import tempfile
import unittest
from compose_sdk_project import compose, frozen, insertion

B = Path(os.environ["O23_BASE"])
# Intentionally not presented to an IDE or claimed to be a vendor project.
def specimen(nl=b"\r\n"):
    return nl.join([b'# Microsoft Developer Studio Project File - Name="Control"',
                    b"# UTF-8? no: \xe4",b"# Begin Project",b"!IF test",
                    b"# ADD CPP /preserved-test-flag",b"!ENDIF",b"# Begin Target",
                    b'# Name "Control"',b'# Begin Group "Header Files"',b"# End Group",
                    b"# End Target",b"# End Project",b""])

class Project(unittest.TestCase):
    def test_control(self):
        for nl in (b"\n",b"\r\n"):
            with self.subTest(nl=nl), tempfile.TemporaryDirectory() as x:
                d=Path(x); t=d/"Example.vcp"; t.write_bytes(specimen(nl))
                a=compose(B,t,d/"first"); b=compose(B,t,d/"second")
                self.assertEqual(a,b)
                self.assertFalse(a["built"] or a["executed"] or a["sdk_provenance_verified"])
                project=(d/"first"/t.name).read_bytes()
                i,n=a["insertion_offset"],a["inserted_bytes"]
                self.assertEqual(project[:i]+project[i+n:],specimen(nl))
                self.assertEqual(a["translation_units"],sorted(k for k in a["files"] if k.endswith(".c")))
                self.assertEqual(len(a["translation_units"]),4)
                self.assertEqual(set(project[i:i+n].split(nl)).intersection(
                    {b"SOURCE=.\\omega023_sources\\"+name.encode() for name in a["files"]}),
                    {b"SOURCE=.\\omega023_sources\\"+name.encode() for name in a["files"]})
                self.assertEqual(project,(d/"second"/t.name).read_bytes())
                self.assertEqual(t.read_bytes(),specimen(nl))
                with self.assertRaises(FileExistsError): compose(B,t,d/"first")
                self.assertEqual(project,(d/"first"/t.name).read_bytes())
    def test_refuse_nonempty_and_ambiguous(self):
        names=frozen(B).SOURCES
        for pattern in [b"# Begin Source File",b"SOURCE=evil.c",b"# Begin Custom Build",
                        b"# Begin Target",b"# Begin Group \"unfinished\"",b"!IF open"]:
            with self.subTest(pattern=pattern), self.assertRaises(ValueError):
                insertion(specimen().replace(b"# End Target",pattern+b"\r\n# End Target"),names)
    def test_malformed(self):
        for malformed in [b"",specimen().replace(b"# Begin Project",b"#unknown"),
                          specimen().replace(b"!IF test",b"!IF test\n"),specimen()+b"\x00"]:
            with self.subTest(size=len(malformed)), self.assertRaises(ValueError):
                insertion(malformed, frozen(B).SOURCES)

if __name__=="__main__": unittest.main(verbosity=2)
