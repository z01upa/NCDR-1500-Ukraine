import copy,itertools,json,sqlite3,tempfile,unittest
from pathlib import Path
from oracle import validate,UNIT
from diagnostic import render,rebind_frame,clip
H=Path(__file__).resolve().parent
def policy():return json.loads((H/'EXAMPLE-POLICY.json').read_text())
def req(seq):return dict(schema='omega025/sequence/1',complete_history=True,legs=[dict(edge=k,start=0,end=UNIT) for k in seq])
class Control(unittest.TestCase):
    def test_enumeration(self):
        p=policy()
        # Independent brute-force definition on all contiguous walks of up to 9 edges.
        es={x['key']:x for x in p['edges']};pat=['F','V1','V2','T'];counts=0
        for mode in ('NO','ONLY'):
            p['rules'][0]['mode']=mode
            traces=[(k,) for k in es]
            while traces:
                s=traces.pop();count=len(s);counts+=1
                violation=any(list(s[i:i+4])==pat for i in range(count)) if mode=='NO' else any(list(s[i:i+j])==pat[:j] and i+j<count and s[i+j]!=pat[j] for i in range(count) for j in (1,2,3))
                v=validate(p,req(s));self.assertEqual(v['status']=='BLOCKED',violation,(mode,s));self.assertEqual(v['road_permissions_granted'],0)
                if count<9:traces.extend(s+(k,) for k in es if es[s[-1]]['target']==es[k]['source'])
        self.assertGreater(counts,100)
    def test_fail_closed(self):
        p=policy()
        for mode in ['coverage','history','leg','partial','join','unknown','hold','conflict']:
            a=copy.deepcopy(p);q=req(['F','V1','V2','X'])
            if mode=='coverage':a['coverage_complete']=False
            if mode=='history':q['complete_history']=False
            if mode=='leg':q['legs'][0]['edge']='missing'
            if mode=='partial':q['legs'][1]['end']=400000
            if mode=='join':q['legs'][2]['edge']='ALT'
            if mode=='unknown':a['edges'][0]['status']='UNKNOWN'
            if mode=='hold':a['holds']=[dict(id='h',edges=['X'],reason='QUALIFIED_UNKNOWN')]
            if mode=='conflict':
                a['rules']=[{'id':'p','mode':'NO','ordered_edges':['V2','X']},{'id':'q','mode':'ONLY','ordered_edges':['V2','X']}]
            self.assertEqual(validate(a,q)['status'],'HELD',mode)
    def test_start_end_and_declared_denial(self):
        p=policy();q=req(['F','V1','V2','X']);q['legs'][0]['start']=300000;q['legs'][-1]['end']=500000
        self.assertEqual(validate(p,q)['status'],'NO_BLOCKER_IN_SCOPE');p['edges'][1]['status']='DENY';self.assertEqual(validate(p,q)['status'],'BLOCKED')
        q['legs'][0]['start']=True
        with self.assertRaises(ValueError):validate(p,q)
    def test_view_rebinding(self):
        self.assertEqual(clip(-200,100,1000,100,0,40,600,320),[(0,100),(600,100)])
        with tempfile.TemporaryDirectory() as d:
            t=Path(d);g=t/'g.sqlite';db=sqlite3.connect(g);db.executescript('CREATE TABLE meta(k,v);CREATE TABLE ways(id,name);CREATE TABLE segments(key,way_id,ax,ay,bx,by);')
            vals=dict(schema='omega025-neutral/v1',disposition='LAB_NON_DRIVABLE_NOT_MP0',profile='control',source_sha256='a'*64,geometry_sha256='b'*64)
            db.executemany('insert into meta values(?,?)',vals.items());db.executemany('insert into ways values(?,?)',[(2,'Вулиця'),(1,'Струмок')]);db.executemany('insert into segments values(?,?,?,?,?,?)',[('a',1,0,0,100,50),('b',2,100,50,70,80)]);db.commit()
            a=t/'a.png';b=t/'b.png';c=t/'c.png';r=render(g,a,width=480,height=320,labels=True);self.assertEqual(r['segments_drawn'],2)
            r0=render(g,b,width=480,height=320,labels=True,angle=45,zoom=2);self.assertNotEqual(r0['rgb_sha256'],r['rgb_sha256'])
            db.execute("update meta set v=? where k='source_sha256'",('c'*64,));db.commit()
            rb=rebind_frame(a,r,g,b);rc=render(g,c,width=480,height=320,labels=True)
            self.assertEqual(rb,rc);self.assertEqual(b.read_bytes(),c.read_bytes());self.assertNotEqual(a.read_bytes(),b.read_bytes())
            with self.assertRaises(ValueError):rebind_frame(a,{**r,'angle':15},g,b)
            db.execute("update ways set name='Редакція' where id=1");db.commit()
            with self.assertRaises(ValueError):rebind_frame(a,r,g,b)
            db.close()
if __name__=='__main__':unittest.main(verbosity=2)
