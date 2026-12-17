from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import json

import offline_view as viewer


class OfflineViewer(TestCase):
    def test_different_bytes_rejected_before_decoder(self):
        with patch.object(viewer,'audit') as reader:
            with self.assertRaisesRegex(ValueError,'SHA-256'):
                viewer.extract(b'\0'*viewer.INPUT_SIZE)
            reader.assert_not_called()

    def test_reviewed_geometry_not_anchor(self):
        synthetic=[{'records':1,'geometry':[(0,[[20,0,0,(700,800),0,'',[(7,8),(9,11)]]])]}]*4
        with patch.multiple(viewer,INPUT_SIZE=3,PIN=viewer.sha256(b'fea').hexdigest(),COUNTS=(1,1,1,1)), \
                patch.object(viewer,'validate',return_value=[1,2,3,4]), \
                patch.object(viewer,'audit',return_value=synthetic):
            result=viewer.extract(b'fea')
            self.assertEqual(result['levels'],[[[7,8,9,11]]]*4)
            with TemporaryDirectory() as d:
                src=Path(d)/'file.fealab'
                out=Path(d)/'out.html'
                src.write_bytes(b'fea')
                self.assertEqual(viewer.export(src,out)['release'],'NO_GO')
                body=out.read_text(encoding='utf-8')
                payload=body.split('<script id="source" type="application/json">',1)[1].split('</script>',1)[0]
                self.assertEqual(json.loads(payload)['levels'],[[[7,8,9,11]]]*4)
                self.assertIn("connect-src 'none'",body)
                with self.assertRaises(FileExistsError):
                    viewer.export(src,out)
