import json
from struct import pack
from unittest import TestCase
from unittest.mock import patch
from city_search import build_search, digest, FILES, decode_bytes, wrap


def fixture():
    labels=['K','KA']+[f'STREET {i:04d}' for i in range(2546)]
    claims={}
    for i,label in enumerate(labels):
        n=15+(i<1021)
        claims[label]=[0,0,{label:[[i+1,s,1] for s in range(n)]}]
    index=json.dumps(dict(index=claims),sort_keys=True).encode()
    cty=b'SIEMENS\0'+bytes(76)+pack('<HII',3,1,272)+bytes(34)+b'KHARKIV'.ljust(144,b'\0')
    rows=b''.join(pack('<IIiiii36s',0,0,100+i,200+i,3,1,k.encode()) for i,k in enumerate(labels))
    rd=cty[:84]+pack('<HII',4,len(labels),94+len(rows))+rows
    return (index,cty,rd),{k:digest(v) for k,v in zip(('index','cty','rd'),(index,cty,rd))}


class CitySearch(TestCase):
    def test_all_keys_and_order_are_reproduced(self):
        a,p=fixture()
        with patch('city_search.INDEX_PIN',p['index']):
            raw,proof=build_search(*a,pins=p)
            self.assertEqual((proof['queries'],proof['unique_source_segments']),(2548,39241))
            self.assertEqual(build_search(*a,pins=p,raw=raw),(raw,proof))
            self.assertEqual(build_search(*a,pins=p),(raw,proof))
            self.assertFalse(proof['native_accepted'])

    def test_bad_physical_and_rewrapped_logical_edits_rejected(self):
        a,p=fixture()
        with patch('city_search.INDEX_PIN',p['index']):
            raw,_=build_search(*a,pins=p)
            for kind,offset in [('CT',108),('CL',134),('RT',107),('RL',94)]:
                file=FILES[kind]
                logical=bytearray(decode_bytes(raw[file])[1]);logical[offset]^=1
                with self.subTest(kind=kind),self.assertRaises(ValueError):
                    build_search(*a,pins=p,raw=dict(raw,**{file:wrap(logical)}))
            with self.assertRaises(ValueError):
                build_search(*a,pins=p,raw=dict(raw,**{FILES['RT']:raw[FILES['RT']][:-1]}))
            stale=bytearray(a[2]);stale[102]^=1
            with self.assertRaisesRegex(ValueError,'pins'):
                build_search(*a[:2],bytes(stale),pins=p)
