from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile
import json
import warnings

import offline_city as city


class OfflineCity(TestCase):
    def test_orientation_multiplicity_and_disagreement(self):
        a=[0,0,2,0]
        b=[2,0,0,0]
        c=[0,1,2,1]
        d=[0,0,1,0]
        self.assertEqual(city.compare([a,a,c],[b,d]),dict(shared=1,mpOnly=[1,2],feaOnly=[1]))
        self.assertEqual(city.compare([a,c],[c,b]),dict(shared=2,mpOnly=[],feaOnly=[]))
        self.assertEqual(city.compare([a],[[0,0,0,0]]),dict(shared=0,mpOnly=[0],feaOnly=[0]))

    def test_zip_reader_rejects_substitution(self):
        with TemporaryDirectory() as temp:
            path=Path(temp)/'test.zip'
            data={k:k.encode('ascii') for k in city.FILES}
            receipt=json.dumps({'outputs':{f:city.digest(data[k]) for k,f in city.FILES.items()}}).encode()
            def write(tamper=False,duplicate=False):
                with ZipFile(path,'w') as z:
                    z.writestr('LAB/CITY-TRANSACTION.json',receipt)
                    for k,f in city.FILES.items():
                        z.writestr('LAB/'+f,b'wrong' if tamper and k=='rd' else data[k])
                    if duplicate:
                        with warnings.catch_warnings():
                            warnings.simplefilter('ignore',UserWarning)
                            z.writestr('LAB/'+city.FILES['rd'],data['rd'])
            with patch.object(city,'PIN',city.digest(receipt)):
                write()
                self.assertEqual(city.get_files(path),data)
                write(tamper=True)
                with self.assertRaisesRegex(ValueError,'unverified resource'):
                    city.get_files(path)
                write(duplicate=True)
                with self.assertRaisesRegex(ValueError,'duplicate ZIP'):
                    city.get_files(path)
