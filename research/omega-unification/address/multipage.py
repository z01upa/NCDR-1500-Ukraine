"""Expand one detached city's guarded host-readback capacity; not stock admission."""
import inspect,sys,json,hashlib
import city_prefix as cp
from pathlib import Path

def change(f,replacements,glob=None):
 text=inspect.getsource(f);env=dict(f.__globals__ if glob is None else glob)
 for a,b in replacements.items():
  if text.count(a)!=1:raise RuntimeError(f'upstream drift: {f.__name__}')
  text=text.replace(a,b)
 exec(compile(text,f'<bounded adaptation of {f.__name__}>','exec'),env)
 return env[f.__name__]

N=256
reader=change(cp.check.logical,{'max_logical_bytes=3072':'max_logical_bytes=131072','ix.block_count == 1':'ix.block_count >= 1'})
class Check:
 def __getattr__(self,k):return getattr(cp.check,k)
check=Check();check.logical=reader
source=change(cp.source,{'1<=len(roads)<=48':f'1<=len(roads)<={N}','len(road_ids)<=48':f'len(road_ids)<={N}'})
emit=change(cp.emit,{'len(v)<=3072':'len(v)<=131072'},dict(cp.emit.__globals__,source=source))
verify=change(cp.verify,{'1<=rl_n<=48':f'1<=rl_n<={N}','1<=rows<=211':'1<=rows<=1024'},dict(cp.verify.__globals__,source=source,check=check))
def bounded(data):
 import struct
 for k,v in data.items():
  size=struct.unpack_from("<I",v,8)[0]
  if k=='RT' and (size-106)//14>1024:
   raise ValueError('capacity exceeded for independent trie auditor')
 return data
def build(spec):
 return bounded(emit(spec))
def main(argv):
 import partial
 partial.emit=build;partial.verify=verify
 partial.run(argv)
if __name__=='__main__':
 main(sys.argv[1:])
