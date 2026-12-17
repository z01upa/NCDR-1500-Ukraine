import unittest
import factory
class Test(unittest.TestCase):
    def test_coverage(self):
        doc=factory.demo(256)
        raw,counts=factory.compile_data(doc)
        self.assertEqual(counts,[224,256,256,256])
        doc['features'].reverse()
        self.assertEqual(factory.compile_data(doc)[0],raw)
    def test_reject(self):
        for key,value in [('kind',195),('masks',[1,2,4,8]),('masks',[None]*4),('anchor',[512,0]),('label','A'*36)]:
            d=factory.demo(8)
            d['features'][0]['properties'][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):
                factory.compile_data(d)
