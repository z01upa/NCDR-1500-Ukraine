"""Cross-check the real adapter CLI against libarchive streams and O25 author edition manifests; emit no resource bytes."""
import argparse
import ctypes as C
import hashlib
import io
import zlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from catalog_provider import BASE, Catalog, MANIFEST_PIN, ISO_PIN, check, reader_pair

HERE=Path(__file__).resolve().parent
def sha(b):return hashlib.sha256(b).hexdigest()
def cli(*args, refusal=None):
    p=subprocess.run([sys.executable,'-B',str(HERE/'catalog_provider.py'),*map(str,args)],capture_output=True,text=True)
    if refusal:
        check(p.returncode==2 and refusal in p.stderr,'missing expected CLI refusal: '+str(args[:1])+p.stderr)
        return
    check(p.returncode==0,'CLI failed: '+p.stderr)
    return json.loads(p.stdout)

def windows_for(n):
    # Include sector edges, a duplicated request, EOF, and a size-clamped tail.
    spans=[(0,min(7,n)),(n,0),(max(0,n-11),min(11,n))]
    if n>=2060: spans+= [(2045,15),(2045,15)]
    if n>=8193: spans+=[(8190,3)]
    if n>=1048580: spans+=[(1048574,6)]
    return spans

def stream_oracle(iso, wanted):
    lib=reader_pair()[0].bind_api()
    archive=lib.archive_read_new(); check(bool(archive),'libarchive allocation failed')
    headers={}; samples={}
    fd=os.open(iso,os.O_RDONLY)
    try:
        check(lib.archive_read_support_format_iso9660(archive)==0 and
              lib.archive_read_support_filter_none(archive)==0 and
              lib.archive_read_open_fd(archive,fd,65536)==0,'libarchive open failed')
        entry=C.c_void_p(); buf=C.create_string_buffer(65536)
        while True:
            rc=lib.archive_read_next_header(archive,C.byref(entry))
            if rc==1:break
            check(rc==0,'libarchive header failure')
            path=lib.archive_entry_pathname(entry).decode().removeprefix('./')
            if not path.startswith('DB/') or stat.S_IFMT(lib.archive_entry_filetype(entry))!=stat.S_IFREG:
                check(lib.archive_read_data_skip(archive)==0,'skip outside DB');continue
            key=path[3:];n=lib.archive_entry_size(entry)
            check(key not in headers,'duplicate DB path')
            headers[key]=n
            if key not in wanted:check(lib.archive_read_data_skip(archive)==0,'skip unrequested body');continue
            spans=windows_for(n);chunks=[bytearray() for _ in spans];pos=0
            while True:
                size=lib.archive_read_data(archive,buf,len(buf))
                check(size>=0,'libarchive read failure')
                if not size:break
                for i,(o,c) in enumerate(spans):
                    a,b=max(o,pos),min(o+c,pos+size)
                    if a<b:chunks[i]+=buf[a-pos:b-pos]
                pos+=size
            check(pos==n,'libarchive member length')
            for (o,c),b in zip(spans,chunks): check(len(b)==c,'window read length')
            samples[key]=[{'offset':o,'bytes':c,'sha256':sha(b)} for (o,c),b in zip(spans,chunks)]
    finally:
        lib.archive_read_free(archive);os.close(fd)
    return headers,samples

def run_image(iso):
    wanted=('BNLZ.MP0','BNLZ.FEA','BNLZ.PDX','ZONE.CFG')
    names,samples=stream_oracle(iso,wanted)
    rows=cli('list','--benelux-image',iso,'--path','DB')
    check({row['name']:row['size'] for row in rows['entries']}==names,'independent catalog differs')
    out={}
    for key in wanted:
        spans=windows_for(names[key])
        opts=['--span='+str(o)+':'+str(n) for o,n in spans]
        actual=cli('windows','--benelux-image',iso,'--key',key,*opts)
        check(actual['windows']==samples[key],'independent libarchive windows differ')
        out[key]=actual['windows']
    cli('windows','--benelux-image',iso,'--key','ZONE.CFG','--span','77:2',refusal='outside resource')
    cli('list','--benelux-image',iso,'--path','NONEXISTENT',refusal='directory absent')
    with Catalog.benelux(iso) as cat:
        roots=cat.namespace_lbas
        # Consumer receives a seekable bounded view, not a physical offset or a copy of the image.
        with cat.open(cat.bind('BNLZ.MP0')) as parent:
            parent.seek(10)
            region=parent.region(18686688,12740)
            check(region.seek(-5,2)==12735 and len(region.read(12))==5 and region.read(1)==b'','bounded tail failure')
            region.seek(0)
            check(parent.tell()==10,'region moved parent position')
        with io.BufferedReader(region,buffer_size=511) as stream:
            d=zlib.decompressobj();packed_h=hashlib.sha256();decoded_h=hashlib.sha256();total=0
            while (b:=stream.read(463)):
                packed_h.update(b);raw=d.decompress(b,21579-total)
                total+=len(raw);decoded_h.update(raw)
                check(not d.unconsumed_tail and total<=21578,'oversize decoded page')
            check(total==21578 and d.eof and not d.unused_data,'invalid ordinary DEFLATE page')
            check(packed_h.hexdigest()=='eeb1718fa726253866a3f5d50b7ce999b9bcfd2f02fd978053ecf6a24126dc2c' and
                  decoded_h.hexdigest()=='d0d078360f124fd9d583db7b7ba3eb70e6c6822e5781032130757cd564c053c9','pinned external page oracle mismatch')
        with cat.open(cat.bind('ZONE.CFG')) as a,cat.open(cat.bind('ZONE.CFG')) as b:
            a.seek(17);b.seek(2)
            check(a.windows([(0,2),(1,4)])==b.windows([(0,2),(1,4)]) and a.tell()==17 and b.tell()==2,'independent cursor disagreement')
    return {'medium_sha256':ISO_PIN,'scope':'HOST_ONLY','logical_scope':'manifest-selected DB subtree; not the complete disc root',
            'manifest_sha256':MANIFEST_PIN,'namespace_DB_LBAs':roots,'ordinary_p80_stream':{'packed_bytes':12740,'decoded_bytes':total,'packed_sha256':packed_h.hexdigest(),'decoded_sha256':decoded_h.hexdigest(),
                                   'matched_prior_independent_oracle':True,'parent_closed_before_consumer':True,'returned_bytes_published':False},
            'member_count':len(names),'declared_bytes':sum(names.values()),
            'independent_stream_reader':'libarchive ISO9660; no raw-sector arithmetic in this oracle',
            'independently_checked_spans':sum(map(len,out.values())),'per_resource_windows':out,
            'cross_eof_refused':True,'unlisted_directory_refused':True,'independent_cursors_verified':True}

def run_directory(private):
    with tempfile.TemporaryDirectory(dir=private) as tmp:
        root=Path(tmp); nested=root/'sets';nested.mkdir()
        blob=bytes(range(127))*245; resource=nested/'held.bin';resource.write_bytes(blob)
        (root/'not-in-edition').write_bytes(b'ignore')
        def manifest(label):
            data=json.dumps({'schema':'ncdr.offline-edition/1','kind':'authored-lab','edition':label,'files':[
                {'key':'map','path':'sets/held.bin','size':len(blob),'sha256':sha(blob)}]}).encode()
            p=root/(label+'.json');p.write_bytes(data);return p,sha(data)
        ma,pa=manifest('A');mb,pb=manifest('B')
        opts=('--directory',root,'--manifest',ma,'--pin',pa)
        check(cli('list',*opts)['entries']==[{'name':'sets','type':'directory'}],'bad root allowlist')
        check(cli('list',*opts,'--path','sets')['entries']==[{'name':'held.bin','type':'file','key':'map','size':len(blob)}],'bad nested enumeration')
        spans=windows_for(len(blob))
        out=cli('windows',*opts,'--key','map',*['--span='+str(o)+':'+str(n) for o,n in spans])
        check(out['windows']==[{'offset':o,'bytes':n,'sha256':sha(blob[o:o+n])} for o,n in spans],'author readback mismatch')
        def rejects(f,word):
            try:f()
            except (ValueError,FileNotFoundError) as e:check(word in str(e),'wrong refusal: '+str(e))
            else:raise AssertionError('operation should have been refused')
        with Catalog.directory(root,ma,pa) as a,Catalog.directory(root,mb,pb) as b:
            key=a.bind('map')
            rejects(lambda:b.open(key),'foreign edition')
            with a.open(key) as h:
                h.seek(12)
                rejects(lambda:h.windows([(0,1),(len(blob),1)]),'outside resource')
                rejects(lambda:h.windows([(False,1)]),'outside resource')
                check(h.tell()==12,'refused batch changed cursor')
                resource.write_bytes(blob[:-1]+bytes([blob[-1]^1]))
                rejects(lambda:a.open(key),'digest')
                h.seek(0);check(h.read(len(blob))==blob,'held open changed')
            resource.unlink();resource.symlink_to(root/'not-in-edition')
            rejects(lambda:a.listdir('sets'),'expected regular')
            resource.unlink()
            rejects(lambda:a.listdir('sets'),'missing declared')
        cli('list','--directory',root,'--manifest',ma,'--pin',pb,refusal='manifest SHA mismatch')
    return {'source':'authored stream fixture (no invented map profile)','entries_recursively_confirmed':2,
            'scoped_enum_omits_unlisted':True,'identical_member_different_edition_refused':True,
            'reopen_detected_same_size_drift':True,'existing_handle_snapshot_unchanged':True,
            'foreign_pin_refused':True,'missing_declared_refused':True,'symlink_refused':True,'rejected_windows_preserved_cursor':True,
            'positive_scatter_windows':len(spans)}
def run():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--iso',required=True,type=Path);p.add_argument('--private-temp',type=Path);a=p.parse_args()
    print(json.dumps({'format':'ncdr.provider026.catalog-replay/1','directory':run_directory(a.private_temp),'licensed_offline':run_image(a.iso),
                      'new_native_file_sessions':0,'W32A':'NOT_OBSERVED','CDFS':'NOT_OBSERVED','Data_Manager':'NOT_OBSERVED','release':'BLOCKER 001 / NO_GO'},indent=2,sort_keys=True))
if __name__=='__main__':run()
