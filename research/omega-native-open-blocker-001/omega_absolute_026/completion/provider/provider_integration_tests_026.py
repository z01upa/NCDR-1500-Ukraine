"""Actual CLI + transaction + established wire consumers; controlled author fixtures only."""
import argparse, hashlib, json, os, struct, subprocess, sys, tempfile
from pathlib import Path
from catalog_provider import Catalog
from edition_session_026 import EditionSession


def expect(fn, word):
    try: fn()
    except (ValueError, FileNotFoundError) as e:
        if word not in str(e): raise
    else: raise AssertionError('missing refusal: '+word)


def run(checkout):
    tree=checkout/'research/omega-native-open-blocker-001'
    sys.path[:0]=[str(tree/'omega_absolute_026/navigation'),str(tree/'omega_absolute_018/resources')]
    import road_strokes, read_strokes, author_search_018, search_read_018
    def digest(data):return hashlib.sha256(data).hexdigest()
    def edition(d,i):
        d.mkdir()
        # Same RT/RL in both editions to exercise identity independent of payload.
        words=(b'ALFA',b'BETA')
        rt,_=author_search_018.subtree(words)
        gen={'RT':rt,'RL':b''.join(w.ljust(46,b'\x00') for w in words),
             'FEA':road_strokes.encode(1024,500,1114+i,508)}
        files=[]
        for key,bb in gen.items():
            (d/key).write_bytes(bb)
            files.append(dict(path=key,key=key,size=len(bb),sha256=digest(bb)))
        # Deterministic bounded-memory stream, larger than legacy read() cap.
        h=hashlib.sha256();chunk=bytes(range(256))*4096
        with (d/'STREAM').open('wb') as f:
            for _ in range(9):f.write(chunk);h.update(chunk)
            f.write(b'tail');h.update(b'tail')
        files.append(dict(path='STREAM',key='STREAM',size=9*len(chunk)+4,sha256=h.hexdigest()))
        data=(json.dumps(dict(schema='ncdr.offline-edition/1',kind='authored-lab',edition='TEST'+str(i),files=files),sort_keys=True)+'\n').encode()
        path=d/'edition.json';path.write_bytes(data)
        return path,digest(data),gen
    def consume(s,g):
        with s.open('RT',g) as rt,s.open('RL',g) as rl,s.open('FEA',g) as fea:
            names=tuple(search_read_018.text_slot(z[0]) for z in struct.iter_unpack('46s',rl.read()))
            tree=search_read_018.trie_read(rt.read(),names)
            assert search_read_018.lookup(tree,names,b'ALFA',exact=True)==[0] or tuple(search_read_018.lookup(tree,names,b'ALFA',exact=True))==(0,)
            return read_strokes.unpack(fea.read())
    with tempfile.TemporaryDirectory() as td:
        t=Path(td);ra,rb=t/'a',t/'b';ma,pa,ga=edition(ra,0);mb,pb,gb=edition(rb,1)
        keys=['RT','RL','STREAM','FEA']
        cli=[sys.executable,str(Path(__file__).with_name('edition_session_026.py')),'--directory',str(rb),'--manifest',str(mb),'--pin',pb,'--chunk','65537',*sum((['--key',k] for k in keys),[])]
        q=subprocess.run(cli,check=True,capture_output=True,text=True)
        receipt=json.loads(q.stdout);assert len(receipt['members'])==4 and receipt['edition_pin']==pb
        with Catalog.directory(ra,ma,pa) as a,Catalog.directory(rb,mb,pb) as b,EditionSession() as s:
            aa=[a.bind(k) for k in keys];bb=[b.bind(k) for k in keys];g=s.replace(a,aa);assert g==1
            assert consume(s,g)==(1024,500,1114,508)
            with s.open('FEA',g) as retained:
                expect(lambda:s.replace(b,[*bb[:3],aa[-1]],g),'foreign edition')
                expect(lambda:s.replace(b,[bb[0],aa[1]],g),'foreign edition')
                expect(lambda:s.replace(b,[bb[0],bb[0]],g),'duplicate')
                # Corrupt exactly one byte of last file, retain same size.
                p=rb/'FEA';v=gb['FEA'];p.write_bytes(v[:-1]+bytes([v[-1]^1]))
                expect(lambda:s.replace(b,bb,g),'digest')
                bad=subprocess.run(cli,capture_output=True,text=True);assert bad.returncode==2 and not bad.stdout and 'digest' in bad.stderr
                assert s.generation==1 and consume(s,g)==(1024,500,1114,508)
                p.write_bytes(v)
                h=s.replace(b,bb,g);assert h==2 and consume(s,h)==(1024,500,1115,508)
                expect(lambda:s.replace(a,aa,g),'stale')
                expect(lambda:s.open('FEA',g),'stale')
                expect(lambda:s.open('omitted',h),'outside')
                assert retained.read()==ga['FEA']
                with s.open('STREAM',h) as left,s.open('STREAM',h) as right:
                    left.seek(-4,2);assert left.read(8)==b'tail' and left.read(1)==b''
                    assert right.tell()==0 and right.read(4)==bytes(range(4))
                    s.close();left.seek(-4,2);assert left.read()==b'tail'
                    expect(lambda:s.open('RT'),'not active')
        return dict(schema='ncdr.026.multi-member-provider-acceptance/1',scope='HOST_ONLY_AUTHORED_FIXTURE',
                    successful_commits=2,streamed_members=receipt['members'],clean_generation_pins=[pa,pb],
                    failed_replacement_preserves_previous=True,duplicate_key_refused=True,
                    same_payload_foreign_edition_refused=True,changed_payload_foreign_edition_refused=True,
                    stale_writer_refused=True,stale_open_refused=True,nonmember_refused=True,
                    two_independent_streams=True,old_open_survives_publication=True,old_open_survives_close=True,
                    changed_one_member_refuses_cli_without_partial_output=True,public_cli_refusal=bad.returncode,
                    decoded_strokes=[[1024,500,1114,508],[1024,500,1115,508]],lookup='ALFA',
                    native_evidence=False,release='BLOCKER 001 / NO_GO')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('checkout',type=Path)
    print(json.dumps(run(p.parse_args().checkout),indent=2,sort_keys=True))
