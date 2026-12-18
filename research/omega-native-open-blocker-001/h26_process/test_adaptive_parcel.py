"""Small fixtures exercise the H26 partition policy, not OEM navigation."""
import unittest

from adaptive_parcel import Planner, MAX_RAW


class AdaptiveTests(unittest.TestCase):
    @staticmethod
    def lane(n, coincident=False):
        xy={i:(1000+2*i,1000+(i%5)) for i in range(n)}
        if coincident:
            xy[n//2+12]=xy[n//2]
        edges={(1,i):(i,i+1) for i in range(n-1)}
        return xy,edges,{k:(0,0) for k in edges}

    def test_exact_serialized_reserve(self):
        xy,edges,named=self.lane(2501)
        tool=Planner(xy,edges,named,2976,1024)
        self.assertFalse(tool.fits(tool.project(set(xy))))
        receipts=[]
        pieces=tool.refine(set(xy),"p005",receipts)
        self.assertEqual({x for _,ns in pieces for x in ns},set(xy))
        self.assertEqual(sum(len(ns) for _,ns in pieces),len(xy))
        place={i:k for k,ids in pieces for i in ids}
        cuts=sum(place[a]!=place[b] for a,b in edges.values())
        total=sum(tool.project(ns)["s7"] for _,ns in pieces)
        self.assertEqual(total,len(named)+cuts)
        self.assertTrue(all(tool.project(ids)["projected_raw"]+1024<=MAX_RAW for _,ids in pieces))
        self.assertGreaterEqual(cuts,1)

    def test_coincident_group_and_incident_neighbors_stay_local(self):
        xy,edges,named=self.lane(2501,True)
        tool=Planner(xy,edges,named,2976,1024)
        pieces=tool.refine(set(xy),"p065",[])
        place={i:k for k,ids in pieces for i in ids}
        equal=(len(xy)//2,len(xy)//2+12)
        self.assertEqual(place[equal[0]],place[equal[1]])
        self.assertTrue(all(place[a]==place[b] for a,b in edges.values()
                            if a in equal or b in equal))

    def test_empty_supply_does_not_invent_s7(self):
        xy,edges,_=self.lane(12)
        item=Planner(xy,edges,{},2976,1024).project(set(xy))
        self.assertEqual(item["s7"],0)
        self.assertEqual(item["raw_bytes"],item["projected_raw"])

    def test_malformed_allowance_rejected(self):
        xy,edges,named=self.lane(12)
        for value in (-1,8193,True):
            with self.assertRaisesRegex(ValueError,"reserved raw"):
                Planner(xy,edges,named,2976,value)


if __name__=="__main__":
    unittest.main()

