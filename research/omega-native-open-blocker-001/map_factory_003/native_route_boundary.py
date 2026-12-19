"""Check stock GetLocation→CoLocation / SetDestination→StartRoute wiring.

Static immutable-code pin and literal/IAT consistency, not runtime acceptance.
Output excludes no security checks and does not create a DB representation.
"""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
from native_street_chain import pin, STOCK, require


def scan(modules):
    text_path = modules/'NavigationRem.dll'/'section_0.bin'
    data_path = modules/'NavigationRem.dll'/'section_2.bin'
    common_path = modules/'CommonData.dll'/'section_0.bin'
    text = pin(text_path, STOCK[0][-1])
    data = pin(data_path, STOCK[2][-1])
    common = pin(common_path, 'a74e6c9c9c39b11e10bb51f15516726592f23f5d09a59a287bc4185c079e4ec7')
    def u(a, w=4):
        b, base = (text, 0xfd1000) if a < 0x10d7000 else (data, 0x10d7000)
        return unpack_from('<I' if w==4 else '<H', b, a-base)[0]
    def loc(ptr, expected):
        require(u(ptr)==expected,'fixed branch/constant drift')
        return f'0x{expected:08x}'
    def check_iat(ptr, thunk, addr):
        require(u(ptr)==thunk and u(thunk)==addr and
                0 <= addr-0x15a1000 < len(common), 'CommonData import target changed')
        return dict(pointer_word=f'0x{ptr:08x}', iat=f'0x{thunk:08x}', bound_code=f'0x{addr:08x}')
    def w(a, v):
        require(u(a,2)==v, f'code or offset changed at {a:08x}')
        return v
    def jsr(a,r):
        require(r>=0 and r<16 and u(a,2)==(0x400b|(r<<8)), 'not the proven native JSR')
        return f'0x{a:08x}'
    def label(code,offset):
        check = (modules/'NavigationRem.dll'/'section_1.bin')
        b=pin(check,STOCK[1][-1])
        p=offset-0x10b4000
        end=p+len(code)
        require(b[p:end+1]==code+b'\0', 'wrong stock function label')
        return code.decode('ascii')

    start_get, start_set, start_route = (
        label(b'CLCLocationComposer::GetLocation',0x10baf38),
        label(b'CNaviBase::SetDestination',0x10b68d0),
        label(b'CNaviBase::StartRoute',0x10b6b34),
    )
    # Assert the actual compare and conditional branches around the runtime guards.
    w(0xfef5f0,0x8803)  # cmp/eq #3,r0, then branch into unavailable/not-initialized path
    w(0xfef5f2,0x8b19)
    w(0xfef630,0x894d)
    w(0xfd63ca,0x4a15)  # cmp/pl r10 (DB vector size)
    w(0xfd63e6,0x3530)  # compare key to -1
    w(0xfd63ea,0x3450)  # compare medium identity integer to index 0
    w(0xfd6446,0x34a3)  # size vs required header plus group payload
    w(0xfd6470,0x3437)  # each selector compared to 7 (first field)
    w(0xfd648c,0x3427)
    getlocation = dict(label=start_get, entry='0x00fef598',
        initialized_guard=dict(context_offset=w(0xfef6ca,0xdb8), test_pc='0x00fef5f0',
          refused_raw_value=3),
        worker_guard=dict(context_offset=16, test_pc='0x00fef62e', accepted_value=0),
        local_position_slot=dict(context_view_delta=w(0xfef888,0x548),
             base=w(0xff4ad6,0x770), count_at=w(0xff4ad2,0x78c), xy_tag_at=0x7f0),
        co_position=dict(call=jsr(0xfef8e2,2), **check_iat(0xfefb50,0x10d7360,0x15a44fc)),
        db_representation_size=dict(header_words=8, per_slot_words=6,
             call=jsr(0xfef6f4,2), **check_iat(0xfef868,0x10d72bc,0x15a45b4)),
        db_representation_coordinate_and_tag=[],
        identity_source=dict(slot=0, call=jsr(0xfef8f6,3),
          reads_at='0x00ff4a10', getter=loc(0xfefb68,0xff4a0c), state_offset=w(0xff4ad6,0x770)))
    for i,(site,r) in enumerate(((0xfef9e4,1),(0xfef9fc,2),(0xfefa14,3))):
        getlocation['db_representation_coordinate_and_tag'].append(
            dict(call=jsr(site,r),index_formula_for_i=f'{11+i} + 6*i',
                **check_iat(0xfefb7c,0x10d72b4,0x15a4660)))
    route_validation = dict(entry='0x00fd63b0',
       size=dict(reader=check_iat(0xfd6408,0x10d7314,0x15a4360),call=jsr(0xfd63c4,1),
                 predicate='strictly positive, then enough for the header and every declared six-word group'),
       matching_representation_key=dict(index=0, reader=check_iat(0xfd6410,0x10d7364,0x15a43ac),
           read_call=jsr(0xfd63da,2), current_context_field=w(0xfd641e,0x4f4),
           predicates=['context key not -1','value equals current context key']),
       per_group=dict(count_index=7,stride=6,start=8, tested_indexes_relative_to_group=[1,2],
           nominal_selector_interval=[0,7]))
    setdestination = dict(label=start_set,entry='0x00fdc468',
       colocation_construct=dict(call=jsr(0xfdc4a6,3),**check_iat(0xfdc5b8,0x10d72f4,0x15a4214)),
       media_context_status=dict(call=jsr(0xfdc556,0),routine=loc(0xfdc5c0,0xfd7734)),
       context_flag_before_validation=w(0xfdc6d6,0x39c),
       validator=dict(call=jsr(0xfdc61a,0),routine=loc(0xfdc6b4,0xfd63b0)),
       assignment=dict(call=jsr(0xfdc628,0),routine=loc(0xfdc6bc,0xfd5ef8),
           verified_assignment=check_iat(0xfd5f1c,0x10d731c,0x15a424c),
           destination_field=w(0xfd5f1a,0x4a0),destination_ready_flag=w(0xfd5f42,0x4a4)))
    startroute = dict(label=start_route,entry='0x00fdd52c',
       database_check=dict(call=jsr(0xfdd65a,0),routine=loc(0xfdd7e4,0xfd3ccc)),
       destination_copy=dict(call=jsr(0xfdd6de,0),routine=loc(0xfdd7d4,0xfd5f48),
           destination_field=w(0xfd609c,0x4a0),destination_ready_flag=w(0xfd60a0,0x4a4)),
       repeats_representation_validation=dict(call=jsr(0xfdd6ec,0),routine=loc(0xfdd7b8,0xfd63b0)),
       route_request_branch=dict(call=jsr(0xfdd824,0),routine=loc(0xfdd990,0xfd4ba4)))
    return dict(scope='native static source-to-consumer prerequisites, not runtime acceptance',
      navigation_text_sha256=sha256(text).hexdigest(), navigation_data_sha256=sha256(data).hexdigest(),
      commondata_text_sha256=sha256(common).hexdigest(),
      getlocation=getlocation, validated_representation=route_validation,
      setdestination=setdestination, startroute=startroute,
      exact_next_missing='A provider-backed LocationComposer result with a genuine DB representation and active matching navigation DB identity.',
      next_witness='From one accepted and live stock session, trace the actual DB representation identity, six-word slot fields, successful assignment of its destination copy, StartRoute reread, and attributable route and maneuver records.',
      authentic_DB_representation=False, destination_assignment_executed=False, start_route_executed=False,
      route_calculated=False, manoeuvres=False, release='NO_GO')


if __name__=='__main__':
    p=ArgumentParser(description=__doc__);p.add_argument('modules',type=Path);a=p.parse_args()
    print(json.dumps(scan(a.modules), sort_keys=True, indent=2))
