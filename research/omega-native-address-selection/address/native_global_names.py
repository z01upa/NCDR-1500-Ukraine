"""Read-only name selection: unchanged stock NaviDB in existing host ABI."""
import json,sys
from pathlib import Path
import native_address as abi
from bisect import bisect_left
from ncdr_mac.zip1 import decode_bytes

def main(stock,shard,global_,source,original):
    keys=json.loads(source.read_bytes())['index']
    names=sorted(keys)
    raw={x:(shard/(x+'.zip1.synthetic')).read_bytes() for x in ('CT','CL')}
    raw.update({x:(global_/('GLOBAL.NON_DRIVABLE.'+x.lower()+'lab')).read_bytes() for x in ('RT','RL')})
    rd=(global_/'GLOBAL.NON_DRIVABLE.rdlab').read_bytes()
    def get_prefix(name):
        i=bisect_left(names,name)
        for n in range(1,len(name)+1):
            p=name[:n]
            if (i==0 or not names[i-1].startswith(p)) and (i==len(names)-1 or not names[i+1].startswith(p)):
                return p
        return name
    desired=['ABRAZUMIVSKA', 'KOSMICHNA', names[1023],names[1024],names[-1]]
    assert all(x in keys for x in desired)
    traces=[]
    for name in desired:
        prefix=get_prefix(name)
        r=abi.run(stock,raw,'K',prefix)
        i=bisect_left(names,name)
        assert r['road']['road_id']==r['road']['logical_row']==i and r['road']['name']==name
        assert rd[118+60*i:154+60*i].partition(b'\0')[0]==name.encode()
        assert r['city']['name']=='KHARKIV'
        traces.append(r)
    decoded={'LABz.'+x.lower():decode_bytes(b)[1] for x,b in raw.items()}
    vm=abi.DB(stock,decoded)
    city=vm.city(b'K')
    vm.select(city['rt_offset'],b'')
    assert vm.call(0x11c0224,abi.T+12,ord('~'),abi.O,abi.O+4,abi.O+8,abi.O+12)==0x80910000
    assert 'LABz.rl' not in vm.opened
    short='AVTOSTRADNA'; long='AVTOSTRADNA NABEREZHNA'
    v=abi.DB(stock,decoded); c=v.city(b'K')
    shared=v.select(c['rt_offset'],short.encode())[-1]
    assert (shared['first'],shared['count'],shared['terminal'])==(bisect_left(names,short),2,1)
    extended=abi.run(stock,raw,'K',get_prefix(long))
    assert extended['road']['name']==long and extended['road']['road_id']==bisect_left(names,long)
    control=abi.run(stock,{k:original.with_suffix('.'+k).read_bytes() for k in raw},'KOSICE(S','ZIZ')
    assert (control['city']['city_id'],control['road']['road_id'],control['road']['name'])==(104577,1637397,'ZIZKOVA')
    print(json.dumps(dict(cases=traces,original_control=control,
                          strict_prefix=dict(input=short,native_state=shared,longer_candidate=extended),negative=dict(status='0x80910000',prefix='~',files=vm.opened),
                          rd_sha256=abi.sha(rd),rd_read_by_stock=False,hardware=False,registration=False,
                          scope='unchanged stock name reader only in host-adapted harness; detached global resources'),indent=2))
if __name__=='__main__': main(*map(Path,sys.argv[1:]))
