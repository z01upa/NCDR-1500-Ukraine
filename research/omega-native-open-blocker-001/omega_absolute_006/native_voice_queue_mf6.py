
"""Native voice queue gates, NOT a voice-engine or sound playback test."""
from argparse import ArgumentParser
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

from pdx_secondary_mf6 import BASE,TREE,need

TEXT=0xfd1000
DATA=0x10b4000
TEXT_PIN='91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9'
DATA_PIN='87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751'
VM_PIN='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'


def voice(repo,modules):
    sys.path.insert(0,str(repo/TREE/'omega_absolute_005'))
    from pdx_primary_mf5 import pin
    from importlib.util import spec_from_file_location,module_from_spec
    text=pin(modules/'NavigationRem.dll/section_0.bin',TEXT_PIN).read_bytes()
    data=pin(modules/'NavigationRem.dll/section_1.bin',DATA_PIN).read_bytes()
    sx=spec_from_file_location('voice_mf6_vm',pin(repo/TREE/'one_road/s4_field_291.py',VM_PIN))
    L=module_from_spec(sx);sx.loader.exec_module(L)

    def w(a):
        return unpack_from('<H',text,a-TEXT)[0]

    def lit(a,x):
        word=w(a)
        need(word>>12==0xd and unpack_from('<I',text,((a+4)&~3)+(word&255)*4-TEXT)[0]==x,
             'unexpected stock log marker linkage')

    def string(a,x):
        need(data[a-DATA:a-DATA+len(x)+1]==x+b'\0','stock marker changed')

    # Immutable evidence connecting diagnostics to callback call shapes.
    lit(0xfe7e34,0x10b8748)
    string(0x10b8748,b'VoiceRequest Start')
    lit(0xfe7fa8,0x10b4aa8)
    string(0x10b4aa8,b'NAVIVoiceRequest')
    lit(0xfe7e48,0x10b875c)
    string(0x10b875c,b'INmiCoreCallback::NaviRequest (Voice Request)')
    lit(0xfea2c6,0x10b4e48)
    string(0x10b4e48,b'NAVIVoiceCancelled')
    string(0x10b87cc,b'VoiceFinished Start')
    lit(0xfe8014,0x10b87a4)
    string(0x10b87a4,b'**** Cancel voice after 2500 ms ***\n')

    T={
        0xfe7fbe:0x61c2,0xfe7fc0:0xe500,0xfe7fc2:0x5115,0xfe7fc4:0x66a3,
        0xfe7fc6:0x410b,0xfe7fc8:0x64c3,0xfe81a4:0xe501,0xfe81a6:0x5334,
        0xfe81a8:0x430b,0xfea2d0:0xe50e,0xfea2d2:0x5224,0xfea2d4:0x420b,
        0xfe7fe8:0x890b
    }
    need(all(w(a)==inst for a,inst in T.items()),'expected stock callback instructions changed')
    need(w(0xfe80a6)==2500,'documentary timeout literal not matching stock')
    q=L.VM(text);q.base=TEXT
    results=[]
    for ix,eventid in enumerate((0,1,318,65535)):
        for pending,other in ((0,0),(1,0),(0,1),(128,255)):
            # Define an explicit inert memory ABI fixture, not a real returned
            # object, media callback, queue pop or callback HRESULT.
            rec=pack('<II2B2x',0,eventid,pending,other)
            rejected=(pending!=0 or other!=0)
            trace=[]
            q.run(rec,entry=0xfe7ee8,stop_at=0xfe7ed8 if rejected else 0xfe7efe,
                  abi={'r0':L.ARGS},allowed=(0xfe7ee8,0xfe7efc),
                  setup=lambda m:m.put(L.ARGS,pack('<I',L.NODE)),output_size=0,budget=20,
                  watch=((L.NODE,L.NODE+len(rec),'scalar queue fixture'),),observer=trace.append)
            need(q.regs()['r10']==eventid and q.regs()['r9']==L.NODE,'voice event word not read')
            need([(e['addr']-L.NODE,e['size'],e['kind']) for e in trace]==
                 [(4,4,'READ'),(8,1,'READ')]+([] if pending else [(9,1,'READ')]),
                 'pending/completion flag contract or read order changed')
            results.append({'synthetic_event_index':ix, 'flags':[pending,other],
                            'candidate_rejected':rejected,'actual_steps':q.steps})
    q.run(pack('<II2B2x',0,3,0,0),entry=0xfe8002,stop_at=0xfe8008,abi={'r9':L.NODE},
          allowed=(0xfe8002,0xfe8006),budget=10,output_size=0)
    need(q.read(L.NODE,12)==pack('<II2B2x',0,3,1,0),'marking leaf changed more than byte +8')
    return {'schema':'mf006-native-voice-queue-abi-v1','base_commit':BASE,'release':'NO_GO',
            'vm_sha256':VM_PIN,'code_sha256':TEXT_PIN,'diagnostic_data_sha256':DATA_PIN,
            'request_dispatch_static':{'callback_vtable_offset':0x14,'selector_r5':0,
                                       'queue_word_offset':4,'queue_word_arg_register':'r6'},
            'finished_dispatch_static':{'callback_vtable_offset':0x10,'selector_r5':1},
            'cancel_dispatch_static':{'callback_vtable_offset':0x10,'selector_r5':14},
            'timeout_delay_literal_static':2500,'positive_candidates':4,'filtered_candidates':12,
            'projections':results,'single_byte_marking_leaf_offset':8,
            'physical_audio':False,'real_route':False,'callback_executed':False,
            'queue_popped':False,'system_results_substituted':False,
            'scope':'genuine stock predicate on synthetic field layouts; static dispatch link only'}


if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    p.add_argument('repo',type=Path)
    p.add_argument('modules',type=Path)
    print(json.dumps(voice(**vars(p.parse_args())),sort_keys=True,indent=2))

