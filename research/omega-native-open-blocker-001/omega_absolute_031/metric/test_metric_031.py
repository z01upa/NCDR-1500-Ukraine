from metric_control_031 import compile_metric, raw, shortest, quant_bound
from metric_words_031 import stored_reader
from short_partition_031 import UF,e5
from tempfile import TemporaryDirectory
import pathlib,json,sqlite3,unittest
from short_partition_031 import run
class MetricWitnesses(unittest.TestCase):
    def test_field_scope(self):
        for path,shape,inrange in [(((2,5000000),(2,5000000)),False,True),(((2,5000000),(2,5000010)),True,True),(((2,5000000),(2,5000010)),False,False),(((2,5000000),(3,5000000)),False,True)]:
            self.assertIsNone(compile_metric(path,has_s10=shape,has_compiled_e5_endpoints=True,verified_domain=inrange))
        g=((2,5000000),(2,5000010));self.assertEqual(stored_reader(compile_metric(g,has_s10=False,has_compiled_e5_endpoints=True,verified_domain=True)),raw(g))
    def test_bound_controls_no_shape_invention(self):
        g=((0,5000000),(1,5000000),(2,5000010))
        self.assertEqual(shortest(g),g);self.assertGreaterEqual(quant_bound(g),10)
    def test_constrained_geometry_oracle(self):
        from itertools import product,pairwise
        from shape_alternatives_031 import layers,predict
        from metric_control_031 import exact_chord
        # Observed hypotheses require fixed endpoints; adversarial authored multi-lift geometry cannot generate an OEM writer rule.
        g=((0,5000000),(-32100,5000200),(-61100,5000700),(90000,5000000))
        candidates=list(product(*layers(g)))
        def costs(v):
            lengths=[exact_chord(a,b) for a,b in pairwise(v)]
            return max(lengths),sum(lengths)
        m=min(costs(v) for v in candidates);metrics={raw(v) for v in candidates if costs(v)==m}
        self.assertIn(predict(g)[3],metrics)
    def test_signed_quantization(self):
        for x,y in [(-250,-2),(-150,-2),(-50,0),(50,0),(150,2),(250,2)]:self.assertEqual(e5(x),y)
    def test_parallel_and_collective_partition(self):
        with TemporaryDirectory() as t:
            d=pathlib.Path(t);s=d/'geo';w=sqlite3.connect(s);w.execute('create table segments(key text,a integer,b integer,ax integer,ay integer,bx integer,by integer)')
            # Two parallel short edges between distinct typed ends, plus an isolated bridge to a third vertex.
            w.executemany('insert into segments values(?,?,?,?,?,?,?)',[(str(i),a,b,a,0,b,0) for i,(a,b) in enumerate(((1,2),(1,2),(2,3)))])
            w.commit();w.close();run(s,d);out=json.loads((d/'COLLECTIVE-TOPOLOGY-031.json').read_text())
            self.assertEqual(out['short_edges'],3);self.assertEqual(out['individually_bridges'],1);self.assertEqual(out['minimum_edges_to_restore_partition'],2);self.assertEqual(out['two_minimum_solutions_symmetric_difference'],2)
if __name__=='__main__':unittest.main()
