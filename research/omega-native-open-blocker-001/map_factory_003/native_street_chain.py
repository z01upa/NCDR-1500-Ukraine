"""MF003 read-only civil street-selection replay with the exact H26/MF002 MP0s.

Runs only pinned, unmodified Siemens SH-4 leaves. ZIP1/file transport and the
bridge between invocation buffers are host-side. No operating system service,
provider result, active LocationComposer, public GetLocation, route, or map
acceptance is simulated. Output contains hashes rather than positions.
"""
from argparse import ArgumentParser
import ast
from collections import Counter
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import platform
import struct
import sys

BASE_COMMIT = 'b24d1acd7240f3dbebb9877ef315a343fb6bf12f'
TREE = Path('research/omega-native-open-blocker-001')
OLD = '824ec2a50abba48c3657e8c894bba4d16c3dcb765140dad8b2298c7e0130b642'
NEW = '2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f'
PIN_MANIFEST = 'da83ee8195e3510ac8f374c09edd9a07cd355c036c3f589c86c69cbb80afd1ad'
PIN_PREVIOUS_STREET = '9d30399bb5258399b030240b1306b5422b0b142bc7bda9995e33886403f168cf'
STOCK = (
    ('NavigationRem.dll', 0, 0xfd1000, 929724, '91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9'),
    ('NavigationRem.dll', 1, 0x10b4000, 140842, '87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751'),
    ('NavigationRem.dll', 2, 0x10d7000, 497977, 'f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3'),
    ('coredll.dll', 0, 0x1fa1000, 0, '9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f'),
)
HELPERS = {
    'h26_process/native_street.py': '4d8b32bb7ffdf6316ffd1466039832c8de1850856d5227f8d1bccc693186c1c4',
    'h23_process/native_address.py': 'b56af6203885fe282171f9c0044379b384b4214bf77d1e1d5a5a597c5792171f',
    'h24_process/spatial_order.py': '3da201bf1a32db097b021c7c9d464e617ea3f548c95ceecb690f653a3c5328e8',
    'h24_process/internal_geometry.py': 'f0a3cf86d3ddca961778eb326af675fd619a5647778dc1c264b08478ace52bce',
    'h25_process/native_position.py': 'e4bbd1351872ae452b36cd7b7c1f0bf970b31375b5d68d389f61c03cea8a0c90',
    'one_road/s4_field_291.py': '9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8',
    'h5_factory/h5_verify.py': 'b86584d59d1fd608a921c1273f8c8827ea7aeb6015ec1de0dda9da1e228de371',
}
READER = Path('research/NCDR-224-Dnipro-Native-S0/tools/NCDR224_INDEPENDENT_VERIFIER.py')
PIN_READER = '773f658ae1a67368eee1cd91fae72dbc94fc57496b9d5e9623b0e13bfdbce90c'
N = struct.Struct('<BIBII')
H = struct.Struct('<HII')
CITY = struct.Struct('<I36sI')
ROAD = struct.Struct('<I3x46s8x')
RD = struct.Struct('<IIiiii36s')
QUERY = (
    (b'KHARKIV', b'KOSMICHNA', 1106),
    (b'KHARKIV', b'KULTURY', 1175),
    (b'PISOCHYN', b'KULTURY', 2817),
)


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def pin(path, sha):
    data = path.read_bytes()
    require(digest(data) == sha, f'input SHA mismatch: {path.name}')
    return data


def load(path, sha, name=None):
    src = pin(path, sha)
    name = name or path.stem
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    exec(compile(src, str(path), 'exec'), vars(module))
    return module


def select_functions(src, names, env):
    """Reuse existing pinned leaf definitions, not their CLI or older test corpus."""
    units = ast.parse(src)
    subset = [node for node in units.body if isinstance(node, ast.FunctionDef) and node.name in names]
    require(set(x.name for x in subset) == set(names), 'old leaf definitions mismatched')
    exec(compile(ast.Module(subset, []), '<pinned leaf definitions>', 'exec'), env)


def lab(repo, modules):
    root = repo / TREE
    nav = load(root / 'one_road/s4_field_291.py', HELPERS['one_road/s4_field_291.py'])
    na = load(root / 'h23_process/native_address.py', HELPERS['h23_process/native_address.py'])
    so = load(root / 'h24_process/spatial_order.py', HELPERS['h24_process/spatial_order.py'])
    street = load(root / 'h26_process/native_street.py', HELPERS['h26_process/native_street.py'])
    reader = load(repo / READER, PIN_READER)
    sections = {addr: pin(modules / name / f'section_{i}.bin', sha)
                for name, i, addr, size, sha in STOCK}
    rom = sections[0xfd1000]

    class Bounded(nav.VM):
        def read(self, a, n):
            for base, b in sections.items():
                if base <= a <= base+len(b)-n:
                    return b[a-base:a-base+n]
            return super().read(a, n)

    def make():
        v = Bounded(rom)
        v.base = 0xfd1000
        return v

    def run(source, lo, hi, abi, n, *, stop=None, setup=None, allowed_extra=(), budget=1500):
        v = make()
        data, _ = v.run(source, entry=lo, allowed=(lo, hi), abi=abi, output_size=n,
                        setup=setup, budget=budget, allowed_extra=allowed_extra,
                        **({} if stop is None else {'stop_at': stop}))
        return data, v

    node, out, stack = nav.NODE, nav.OUT, nav.STACK
    p = dict(make=make, run=run, NODE=node, OUT=out, STACK=stack, struct=struct,
             U=street.u, pin=digest, META=0x14000000, GEOM=0x15000000,
             ADDR=0x16000000, PTR=0x17000000,
             USED=((0x104d3f8, 0x104d40c), (0x104d6f0, 0x104dbe4),
                   (0xff87cc, 0xff87d2), (0x1fcb2a4, 0x1fcb436)))
    p['METRIC'] = ((0x103b53c, 0x103b6ba), (0x106b420, 0x106b472),
                   (0x10b3bcc, 0x10b3bd2), (0x1fbd98c, 0x1fbdcec),
                   (0xff8910, 0xff8916), (0x1fbf638, 0x1fbf6d2))
    select_functions(pin(root/'h24_process/internal_geometry.py',
                      HELPERS['h24_process/internal_geometry.py']),
                     ('chords', 'native_wrapper_tail', 'select', 'I', 'points'), p)
    p['G'] = p
    p['choose'] = p['select']
    select_functions(pin(root/'h25_process/native_position.py',
                      HELPERS['h25_process/native_position.py']),
                     ('norm', 'vertices', 'p32', 'slot'), p)
    original_run = p['run']
    def capture(source, lo, hi, abi, n, **kw):
        data, v = original_run(source, lo, hi, abi, n, **kw)
        if lo == 0xfeac82:
            # Only an unmodified function's actual output buffer is captured.
            p['actual_previous_slot_state'] = data
        return data, v
    p['run'] = capture
    return street, (na, so, p, reader)


def exact(field):
    label, end, padding = field.partition(b'\0')
    require(label and end and not any(padding), 'invalid or unterminated author ASCII name')
    return label


def body(data, type_id, size=None):
    i, n, end = H.unpack_from(data, 84)
    require(i == type_id and end == len(data), 'logical type or extent drift')
    require(size is None or n*size == len(data)-94, 'logical record count drift')
    return n, data[94:]


def trie(nodes, names, key):
    require(len(nodes) >= N.size and len(nodes) % N.size == 0, 'tree extent')
    count = len(nodes)//N.size
    pos, depth = 0, 0
    for _ in range(len(key)+2):
        k, child, n, lo, span = N.unpack_from(nodes, N.size*pos)
        require(0 <= lo < lo+span <= len(names), 'invalid tree list interval')
        if not n:
            require(child == 0 and span == 1, 'ambiguous terminal')
            return (lo if names[lo] == key else None), depth
        require(pos < child <= child+n <= count, 'invalid child interval')
        byte = key[depth] if depth < len(key) else 0
        children = [j for j in range(child, child+n) if nodes[N.size*j] == byte]
        require(len(children) < 2, 'ambiguous key in trie')
        if not children:
            return None, depth
        pos = children[0]
        depth += bool(byte)
    raise ValueError('recursive trie')


def open_docs(transaction, root):
    manifest = json.loads(pin(transaction/'H26-MAP-FACTORY-002-MANIFEST.json', PIN_MANIFEST))
    require(manifest['mp0_sha256'] == NEW and manifest['old_mp0_sha256'] == OLD and
            not manifest['installable'] and not manifest['drivable'] and not manifest['native_accepted'],
            'source package not the pinned disabled baseline')
    sys.path.insert(0, str(root/'metadata_lab'))
    zip1 = load(root/'h5_factory/h5_verify.py', HELPERS['h5_factory/h5_verify.py'])
    resources = manifest['resources']
    require(set(resources) == {'MP0', 'FEA', 'CTY', 'CT', 'CL', 'RT', 'RL', 'RD'}, 'resource roster')
    docs = {}
    for k, row in resources.items():
        rel = Path(row['file'])
        require(row['bound_to_mp0_sha256'] == NEW and rel.parent == Path('disabled')
                and len(rel.parts) == 2, 'resource pin not in disabled transaction')
        raw = pin(transaction/rel, row['sha256'])
        require(len(raw) == row['bytes'], 'resource byte extent')
        if k in {'CTY', 'CT', 'CL', 'RT', 'RL'}:
            # Only already pinned immutable laboratory bytes reach this path.
            docs[k] = zip1.decode_zip1(raw)[0]
        else:
            docs[k] = raw
    return docs


def resolve(d, city_key, road_key):
    _, ct = body(d['CT'], 20, N.size)
    _, cl = body(d['CL'], 19, CITY.size)
    _, cty = body(d['CTY'], 3, 178)
    _, rt = body(d['RT'], 22)
    _, rl = body(d['RL'], 21, ROAD.size)
    nrd, rd = body(d['RD'], 4, RD.size)
    cities = list(CITY.iter_unpack(cl))
    i, dc = trie(ct, [exact(x[1]) for x in cities], city_key)
    if i is None:
        return None, dict(city_tree_depth=dc, missing='city')
    city, name, off = cities[i]
    require((city+1)*178 <= len(cty), 'CL city ordinal outside CTY')
    city_row = cty[178*city:178*(city+1)]
    require(struct.unpack_from('<I', city_row)[0] == city and exact(city_row[34:70]) == city_key,
            'CTY/CL city identity drift')
    require(0 <= off <= len(rt)-12, 'RT partition bounds')
    lo, hi, nodes = struct.unpack_from('<III', rt, off)
    end = off+12+nodes*N.size
    require(lo <= hi < len(rl)//ROAD.size and end ==
            (cities[i+1][2] if i+1<len(cities) else len(rt)), 'RT group extent')
    roads = list(ROAD.iter_unpack(rl[lo*ROAD.size:(hi+1)*ROAD.size]))
    j, dr = trie(rt[off+12:end], [exact(x[1]) for x in roads], road_key)
    details = dict(city=city, city_tree_depth=dc, city_record_sha256=digest(city_row),
                   road_tree_depth=dr)
    if j is None:
        return None, dict(details, missing='street')
    k, label = roads[j]
    require(k < nrd, 'RL RD ordinal outside resource')
    row = rd[k*RD.size:(k+1)*RD.size]
    city_id, _, *_, road_label = RD.unpack(row)
    require((city_id, exact(road_label), exact(label)) == (city, road_key, road_key),
            'cross-city same-name RD substitution')
    return k, dict(details, rd=k, rd_row_sha256=digest(row), rl_ordinal=lo+j)


def physical_pages(street, m, old, new, rd):
    na = m[0]
    require(street.get(new, 86) == street.get(old, 86) == 82, 'changed parcel roster')
    require(new[64:84] == old[64:84], 'compatibility bytes changed')
    pages = {}
    for j in range(82):
        a, b = na.parcel(old, j), na.parcel(new, j)
        wire_a, count = na.table(a, 7)
        wire_b, n = na.table(b, 7)
        require(wire_a == wire_b and count == n, 'S7 changed from pinned H26')
        pages[j] = wire_b
    require(sum(map(len, pages.values())) == 44204*7, 'incomplete physical S7')
    return street.read_graph(na, new, rd, pages, m[3]), pages


def gather(street, m, physical, rd_no, order):
    na, _, f, _ = m
    selected = {p: [e for e, _, rd in item[2] if rd == rd_no] for p, item in physical.items()}
    require({p for p, seq in selected.items() if seq} <= set(order), 'RD box omits physical S7')
    qty = sum(map(len, selected.values()))
    require(qty > 0, 'selected road lacks real S7')
    rows, batches, step_summary, normalized = b'', {}, Counter(), {}
    node, out = f['NODE'], f['OUT']
    for p in order:
        raw, wire, _, g = physical[p]
        if not wire:
            continue
        # The full physical S7 table is fed to stock code; only the oracle filters.
        s7, normsteps = na.normalize(f['make'], node, out, 7, wire, len(wire)//7)
        have = len(rows)//52
        new_rows, collectsteps = street.append_stock(m, rows, wire, s7, p, rd_no, selected[p], qty+1)
        step_summary.update(s7_normalization=normsteps, s7_collection=collectsteps)
        if selected[p]:
            native = f['norm'](raw)
            rows, enrichsteps = street.enrich(m, native, new_rows, have, g)
            batches[p] = rows[52*have:]
            normalized[p] = native
            step_summary.update(geometry_normalization=native[2], candidate_enrichment=enrichsteps)
        else:
            require(new_rows == rows, 'wrong street match')
    require(len(rows) == qty*52, 'stock append count differs from true S7')
    wanted = [(p<<12)|e for p in order for e in selected[p]]
    got = [street.get(rows, i) for i in range(0, len(rows), 52)]
    require(got == wanted, 'stock candidate order differs from independent wire order')
    return rows, got, batches, normalized, dict(step_summary)



def getlocation_consumes_real_slot(f, expected_slot_sha256):
    '''Trace only caller-side operands, stop BEFORE either CoLocation setter.'''
    import struct
    node, frame = f['NODE'], f['OUT']
    state = f['actual_previous_slot_state']
    expected = state[0x7f0:0x7fc]
    require(digest(expected) == expected_slot_sha256, 'slot bytes not from the preceding native write')
    wanted = struct.unpack('<III', expected)
    _, v = f['run'](state, 0xfef8b8, 0xfef8e0, dict(r11=node, r14=frame), 0,
                    allowed_extra=((0xff4b84, 0xff4ba6), (0xff4ba8, 0xff4bcc),
                                   (0xff4bd0, 0xff4bf4)), stop=0xfef8e2)
    regs = v.regs()
    require((regs['r5'], regs['r6'], regs['r7']) == wanted and regs['r2'] == 0x15a44fc,
            'real SetPosition caller arguments differ from the unmodified slot')
    trace = {e['pc'] for e in v.events if e['reads']}
    require({'0x00FF4BA2', '0x00FF4BC8', '0x00FF4BF0'} <= trace,
            'slot did not actually reach the three position getters')
    position = dict(caller='0x00fef8e2', called_target='0x015a44fc', argument_sha256=digest(expected),
                    argument_registers=['r5', 'r6', 'r7'], stock_steps=v.steps,
                    setter_entered=False)
    # Obtain the native group base, but stop before the first non-XY slot
    # getter: its graph-provider-derived state is not available.
    _, v = f['run'](state, 0xfef982, 0xfef990, dict(r12=0, r11=node, r14=frame), 0,
                    stop=0xff4b18)
    group = v.regs()['r10']
    require(group == 8, 'wrong six-word base or slot projection')
    cuts = (
        (0xfef9d0, 0xfef9e4, (0xff4b84, 0xff4ba6), 'r1', 0),
        (0xfef9e8, 0xfef9fc, (0xff4ba8, 0xff4bcc), 'r2', 1),
        (0xfefa00, 0xfefa14, (0xff4bd0, 0xff4bf4), 'r3', 2),
    )
    db = []
    for lo, stop, getter, target_register, i in cuts:
        _, v = f['run'](state, lo, stop-2, dict(r11=node, r12=0, r14=frame, r10=group),
                        0, stop=stop, allowed_extra=(getter,))
        z = v.regs()
        require((z['r5'], z['r6'], z[target_register]) == (group+3+i, wanted[i], 0x15a4660),
                'native DB representation argument, index, or setter target disagreement')
        db.append(dict(index=z['r5'], argument_sha256=digest(struct.pack('<I', z['r6'])),
                       caller=f'0x{stop:08x}', called_target='0x015a4660', stock_steps=v.steps,
                       setter_entered=False))
    return dict(position_arguments=position, db_representation_arguments=db,
                independent_local_cuts=True, slots_created_by_live_location_composer=False)

def run(repo, pkg, old_path, modules):
    d = open_docs(pkg, repo/TREE)
    s, m = lab(repo, modules)
    old = pin(old_path, OLD)
    g, pages = physical_pages(s, m, old, d['MP0'], d['RD'])
    results = []
    for city, r, rd_expected in QUERY:
        k, audit = resolve(d, city, r)
        require(k == rd_expected, 'wrong query owner')
        order, spatial = s.cover(m, d['MP0'], d['RD'][94+60*k:154+60*k])
        rows, keys, batches, normed, steps = gather(s, m, g, k, order)
        chosen, no_number = s.choose(m, rows, 0)
        _, number_control = s.choose(m, rows, 125)
        require(not number_control['exact'], 'numeric match claimed with no S8/S9')
        p = chosen >> 12
        point = s.trace_position(m, normed[p], g[p][0], g[p][3], rows[:52])
        require(not point['stored_length_is_sentinel'] and point['half_of_stored_length_used'] > 0
                and not point['point_is_first_vertex'], 'metric position failed to move beyond first vertex')
        reverse = None
        if len(batches) > 1:
            kr, reverse = s.choose(m, b''.join(batches[z] for z in reversed(order) if z in batches), 0)
            require(kr != chosen, 'parcel-order contrast failed')
        results.append(dict(city=city.decode(), road=r.decode(), host_lookup=audit,
              geometry_to_position_slot=point,
              stock_position_and_db_arguments=getlocation_consumes_real_slot(
                  m[2], point['point_slot']['exact_12_byte_write_sha256']), scope='author S7 only, no house', selected=no_number,
              positive_house_query_negative=number_control, spatial=spatial,
              native_abi_steps=steps, matched=len(keys), matched_parcels=len(batches),
              candidate_keys_sha256=digest(b''.join(s.u(i) for i in keys)),
              candidate_sha256=digest(rows), reversed_parcel_order_control=reverse))
    require(results[1]['selected']['selected_key'] != results[2]['selected']['selected_key'] and
            results[1]['geometry_to_position_slot']['point_slot']['exact_12_byte_write_sha256'] !=
                results[2]['geometry_to_position_slot']['point_slot']['exact_12_byte_write_sha256'],
            'same-name city runs collapsed into one result')
    kos = results[0]
    require(kos['candidate_sha256'] == PIN_PREVIOUS_STREET and kos['matched'] == 48
            and kos['selected']['selected_key'] == '0x00027015', 'H26 street compatibility drift')
    p = 39
    raw = m[0].parcel(old, p)
    g0 = m[3].read(raw)
    # Repeat the geometry→slot stage with the exact original H26 S5 word; the
    # previous whole-street H26 proof supplies the identical candidate hash.
    order = tuple(kos['spatial']['emitted_parcels'])
    rows, _, _, _, _ = gather(s, m, g, 1106, order)
    before = s.trace_position(m, m[2]['norm'](raw), raw, g0, rows[:52])
    after = kos['geometry_to_position_slot']
    witness_before = getlocation_consumes_real_slot(m[2], before['point_slot']['exact_12_byte_write_sha256'])
    require(witness_before['position_arguments']['argument_sha256'] !=
                kos['stock_position_and_db_arguments']['position_arguments']['argument_sha256'],
            'old H26 sentinel and MF002 position indistinguishable at the actual setter arguments')
    require(before['stored_length'] == 1 and before['half_of_stored_length_used'] == 0
            and before['point_is_first_vertex']
            and before['geometry_sha256'] == after['geometry_sha256']
            and before['point_slot']['exact_12_byte_write_sha256'] !=
                after['point_slot']['exact_12_byte_write_sha256'],
            'old/new controlled geometry and position differ unexpectedly')
    k, miss = resolve(d, b'PISOCHYN', b'KOSMICHNA')
    require(k is None and miss['missing'] == 'street', 'borrowed Kharkiv-only street in Pisochyn')
    k, absent_city = resolve(d, b'NOT A CITY', b'KOSMICHNA')
    require(k is None and absent_city['missing'] == 'city', 'unknown city lookup did not refuse')
    return dict(scope='pinned MF002 host city/street lookup plus unchanged native RD/S7/position leaves',
          base_commit=BASE_COMMIT, mp0_before_sha256=OLD, mp0_after_sha256=NEW,
          transaction_manifest_sha256=PIN_MANIFEST, rd_sha256=digest(d['RD']),
          s7_wire_sha256=digest(b''.join(pages.values())), physical_s7_count=44204,
          original_h26_kosmichna_slot=before, original_h26_getlocation_arguments=witness_before,
          controls=results,
          wrong_city_negative=miss, unknown_city_negative=absent_city,
          source='isolated routines; host file reads, decompression, query selection, and handoffs',
          provider_opened=False, native_city_street_public_api=False, live_GetLocation=False,
          DB_CoLocation=False, SetDestination=False, routes=False, manoeuvres=False,
          install_iso=False, release='NO_GO')


if __name__ == '__main__':
    import pypcode
    if sys.flags.optimize or pypcode.__version__ != '3.3.3' or platform.python_version_tuple()[:2] != ('3','12'):
        raise SystemExit('Use Python 3.12 without -O and PyPcode 3.3.3')
    p = ArgumentParser(description=__doc__)
    for a in ('repository', 'detached_transaction', 'pinned_h26_mp0', 'stock_modules'):
        p.add_argument(a, type=Path)
    a = p.parse_args()
    print(json.dumps(run(a.repository, a.detached_transaction, a.pinned_h26_mp0, a.stock_modules),
                     indent=2, sort_keys=True))
