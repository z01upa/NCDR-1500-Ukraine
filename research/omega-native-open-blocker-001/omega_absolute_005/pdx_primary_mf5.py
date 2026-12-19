"""Reconstruct primary PDX bucket policy; read-only OEM controls and lab compiler.

No ISO, complete PDX, edition token, POI category policy, source address,
opaque row field, native resource status or provider response is generated.
"""
from argparse import ArgumentParser
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass
from hashlib import file_digest, sha256
from importlib.util import module_from_spec, spec_from_file_location
from itertools import groupby
import json
from pathlib import Path
from struct import Struct, unpack_from
import sys

BASE = 'a3089824ad20ced023a7b29e815beea52d4ed284'
TREE = 'research/omega-native-open-blocker-001'
TRAIN = '7184'
IDS = ('7178', '7182', '7183', '7184', '7185', '7186', '7187', '7188')
TARGET = 67  # Inferrable from TRAIN alone; never fitted on a held-out original.
IDX = Struct('>3I')
CAT = Struct('>10IB')
HEAD = Struct('>6i10I')
H = {
    'genesis_001/regional_metadata.py': 'bffd77213d97052f93916b3068ed1617daa407cd672fa3f15fa2fd570d13a954',
    'map_factory_004/resource_coherence.py': 'f22747bd9b17e0396d613406823216e18b7146ef5197646dcbf55075c5c4725e',
}
U32 = 0xFFFFFFFF


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def hx(b):
    return sha256(b).hexdigest()


def pin(path, digest):
    with path.open('rb') as f:
        require(file_digest(f,'sha256').hexdigest() == digest, 'pinned source SHA mismatch')
    return path


def import_helpers(repo, file):
    p = pin(repo / TREE / file, H[file])
    s = spec_from_file_location('mf5addr_' + p.stem, p)
    m = module_from_spec(s)
    s.loader.exec_module(m)
    return m


def cstr(b, p, end):
    q = b.find(b'\0', p, end)
    require(q >= p, 'unterminated row field')
    return b[p:q], q+1


@dataclass(frozen=True)
class CityRow:
    """One already-resolved wire row; does not assign identity or build metadata."""
    wire: bytes
    city: int


@dataclass(frozen=True)
class Bucket:
    first: int
    last: int
    rows: int
    offset: int
    before_last_city: int
    cities: int


def rows(b, start, stop, n):
    """Independently delimit complete primary rows, without guessing fields."""
    at = start
    for _ in range(n):
        before = at
        _,at = cstr(b, at, stop)
        _,at = cstr(b, at, stop)
        require(at+8 <= stop, 'primary row numbers out of bounds')
        _, city = unpack_from('>II', b, at)
        city_name,at = cstr(b, at+8, stop)
        _,at = cstr(b, at, stop)
        at += 20
        require(at <= stop, 'primary row trailer out of bounds')
        yield CityRow(b[before:at],city),city_name
    require(at == stop, 'primary directory count and row bytes disagree')


def compile_primary(mode, ordered_rows, *, target=TARGET, start_offset=0):
    """Stage one primary index category; keep each already-ordered city run atomic.

    This worker only accepts *already bound* CityRow objects. Public author entry
    is compile_bound_primary(), which rejects unpinned CTY, MP0 or wire manifests.
    The concatenated payload is unchanged; unknown row fields are not written.
    """
    require(type(mode) is int and mode in (1,2), 'only observed primary modes 1/2')
    require(type(target) is int and 0<target<=U32, 'invalid target')
    require(type(start_offset) is int and 0<=start_offset<=U32,'invalid initial offset')
    payload = bytearray()
    index = bytearray()
    buckets = []
    first = last = None
    p = start_offset
    n = cities = before = 0

    def flush():
        nonlocal first, p,n,cities,before
        require(first is not None and 0<n<=U32,'bad primary run count')
        index.extend(IDX.pack(first, n, p))
        buckets.append(Bucket(first,last,n,p,before,cities))
        p = start_offset + len(payload)
        n = cities = before = 0
        first = None

    for city,run in groupby(ordered_rows, key=lambda r:r.city):
        require(type(city) is int and 0<=city<=U32 and (last is None or city>last),
                'rows must already be in ascending complete city runs')
        before = n
        if first is None:
            first = city
        for row in run:
            require(type(row) is CityRow and type(row.wire) is bytes and len(row.wire)>=32,
                    'unsupported or missing wire row')
            payload.extend(row.wire)
            n+=1
        require(start_offset+len(payload)<=U32, 'primary payload offset overflow')
        last=city
        cities+=1
        if mode==1 or n>=target:
            flush()
    if n:
        flush()
    require(bool(buckets),'empty primary category is unestablished')
    return bytes(index), bytes(payload), tuple(buckets)


def cty_table(logical):
    require(len(logical)>=94, 'CTY header')
    token,n,length = unpack_from('<HII',logical,84)
    require(token==3 and n>0 and length==len(logical)==94+178*n, 'CTY extent')
    out=[]
    for i in range(n):
        record=logical[94+178*i:94+178*(i+1)]
        require(unpack_from('<I',record)[0]==i,'CTY self-ordinal does not match')
        name=record[34:110].split(b'\0',1)[0]
        require(bool(name),'empty city name')
        out.append((name,hx(record)))
    return out


@dataclass(frozen=True)
class Binding:
    """Actual caller bytes + pinned claim; no textual edition matching as identity."""
    mp0_sha256: str
    physical_cty_sha256: str
    logical_cty_sha256: str
    input_rows_sha256: str


def compile_bound_primary(mode, mp0, physical_cty, logical_cty, row_manifest, claim):
    """Produce detached primary directory+unchanged validated author payload.

    Manifest rows are triples [CTY ordinal, CTY record SHA, complete wire hex].
    Claims must come from one reviewed upstream transaction. The manifest
    does not establish provenance by itself; this method verifies consistency.
    """
    require(type(claim) is Binding and
            (hx(mp0),hx(physical_cty),hx(logical_cty),hx(row_manifest)) ==
            (claim.mp0_sha256,claim.physical_cty_sha256,claim.logical_cty_sha256,claim.input_rows_sha256),
            'mixed MP0/CTY or unpinned row manifest')
    require(len(mp0)>=114 and len(row_manifest)<=64*2**20, 'bounded compiled source')
    require(inflate_author_cty(physical_cty)==logical_cty,'logical CTY not the same physical CTY')
    cities=cty_table(logical_cty)
    plans=json.loads(row_manifest)
    require(type(plans) is list,'expected a list of reviewed row inputs')
    def feed():
        for item in plans:
            require(type(item) is list and len(item)==3,'malformed row decision')
            ix,record_sha,blob=item
            require(type(ix) is int and 0<=ix<len(cities) and record_sha==cities[ix][1],
                    'CTY ordinal does not own the pinned record')
            require(type(blob) is str and len(blob)<=4096,'row wire extent outside lab family')
            raw=bytes.fromhex(blob)
            [(r,nm)]=rows(raw,0,len(raw),1)
            require(r.city==ix and nm==cities[ix][0],
                    'wire row city ordinal or label does not match the typed decision')
            yield r
    idx,data,b=compile_primary(mode,feed())
    return idx,data,dict(schema='mf005-bound-detached-primary-v1',profile='NON_DRIVABLE',
                         bound_mp0_sha256=claim.mp0_sha256,physical_cty_sha256=claim.physical_cty_sha256,
                         cty_sha256=claim.logical_cty_sha256,input_rows_sha256=claim.input_rows_sha256,
                         mode=mode,rows=sum(x.rows for x in b),buckets=len(b),
                         directory_sha256=hx(idx),payload_sha256=hx(data),
                         native_map_open=False,full_pdx=False,release='NO_GO')


def inflate_author_cty(data):
    # Bounded ZIP1 read-only, including exact stream/cadence and maximum.
    import zlib
    require(len(data)>=24,'short ZIP1 CTY')
    tag,step,size,maximum=unpack_from('<4s3I',data)
    require(tag==b'zip\1' and step==3072 and 94<=size<=64*2**20,'CTY ZIP1 envelope')
    n=(size+step-1)//step
    require(20+4*n<=len(data),'truncated CTY directory')
    p=unpack_from(f'<{n+1}I',data,16)
    require(p[0]==20+4*n and p[-1]==len(data),'wrong CTY directory extent')
    out=bytearray()
    high=0
    for j,(a,b) in enumerate(zip(p,p[1:])):
        require(p[0]<=a<b<=len(data) and b-a<=6144,'bad CTY page span')
        high=max(high,b-a)
        want=min(step,size-step*j)
        require(b-a!=want,'ambiguous CTY page in constrained author profile')
        z=zlib.decompressobj()
        try:
            x=z.decompress(data[a:b],want+1)
        except zlib.error as e:
            raise ValueError('invalid CTY ZIP1 stream') from e
        require(z.eof and not z.unused_data and not z.unconsumed_tail and len(x)==want,'invalid CTY page')
        out.extend(x)
    require(len(out)==size and high==maximum,'CTY total or maximum differs')
    return bytes(out)


def original_inputs(repo, i, iso):
    iso_helper=import_helpers(repo,'genesis_001/regional_metadata.py')
    helper=import_helpers(repo,'map_factory_004/resource_coherence.py')
    pin(iso,iso_helper.ISOS[i])
    with iso.open('rb') as f:
        pvd=iso_helper.read(f,32768,2048)
        require(pvd[:7]==b'\1CD001\1','missing ISO PVD')
        root=iso_helper.directory(f,iso_helper.ir(pvd[156:190]))
        db=iso_helper.directory(f,root['DB'])
        b={}
        for typ in ('CTY','PDX'):
            [(start,sz)]=[p for name,p in db.items() if name.endswith('.'+typ)]
            require(0<sz<=128*2**20,'input resource extent')
            b[typ]=iso_helper.read(f,start,sz)
        d={t:helper.zip1(b[t])[0] for t in ('CTY','PDX')}
    t=lambda b:b[48:64].split(b'\0',1)[0]
    require(bool(t(d['CTY'])) and t(d['CTY'])==t(d['PDX']),'stock PDX and CTY edition differ')
    return d['PDX'],d['CTY'],{'iso_sha256':iso_helper.ISOS[i],
        **{t+'_physical_sha256':hx(b[t]) for t in ('CTY','PDX')},
        **{t+'_logical_sha256':hx(d[t]) for t in ('CTY','PDX')}}


@dataclass(frozen=True)
class StockCategory:
    code: int
    mode: int
    declared_rows: int
    label_tallies: dict
    entries: tuple
    city_runs: tuple
    wire_rows: tuple
    payload_extent: tuple
    directory_extent: tuple


def stock_categories(pdx, cty):
    """Read original primary directory window; secondary membership untouched."""
    cities=cty_table(cty)
    require(len(pdx)>=158 and pdx[:16].rstrip(b'\0')==b'SIEMENS' and
            unpack_from('<HII',pdx,84)==(26,0,0),'PDX profile')
    x,y,xx,yy,w,h,ncat,cat,nidx,idx,nrows,body,nidx2,idx2,nrows2,body2=HEAD.unpack_from(pdx,94)
    require(w==xx-x>0 and h==yy-y>0 and 0<ncat and 158==cat<idx<body<idx2<body2<=len(pdx) and
            idx+12*nidx==body and idx2+12*nidx2==body2,'PDX extent')
    index=tuple(IDX.iter_unpack(memoryview(pdx)[idx:body]))
    require(index[0][2]==0,'first primary offset')
    pos=cat
    nxt=total=0
    observed=set()
    for _ in range(ncat):
        _,pos=cstr(pdx,pos,idx)
        require(pos+CAT.size<=idx,'category extent')
        code,n,ng,rel,dx,dy,nx,ny,ng2,off2,mode=CAT.unpack_from(pdx,pos)
        pos+=CAT.size
        require(code not in observed and mode in (1,2) and rel==12*nxt and nxt+ng<=nidx and ng>0,
                'primary category shape')
        observed.add(code)
        seq=[]
        runs=[]
        label_tallies=Counter()
        start_index=nxt
        start_rows=body+index[nxt][2]
        last=-1
        for j in range(nxt,nxt+ng):
            key,count,off=index[j]
            a=body+off
            end=body+index[j+1][2] if j+1<len(index) else idx2
            require(body<=a<end<=idx2 and 0<count<=(end-a)//32,'primary bucket extent')
            bucket=[]
            ords=Counter()
            for row,label in rows(pdx,a,end,count):
                k=row.city
                require(last<=k<len(cities),'primary ordinal range or order')
                if not bucket:
                    require(k==key and k>last,'bucket key not the first city or split city')
                nm=cities[k][0]
                # Label aliases on original discs are observations, not a
                # safe rule to guess or regenerate author labels.
                label_tallies['row_label_equals_full_cty']+=label==nm
                label_tallies['row_label_equals_cty_or_first_comma_prefix']+=label in (nm,nm.split(b',',1)[0])
                label_tallies['row_label_equals_first_36_cty_or_comma_prefix']+=label in (nm[:36],nm[:36].split(b',',1)[0])
                last=k
                bucket.append(row)
                ords[k]+=1
            require(mode!=1 or len(ords)==1,'mode 1 is not single city')
            seq.extend(bucket)
            runs.append(tuple(ords.items()))
        nxt+=ng
        total+=len(seq)
        yield StockCategory(code,mode,n,dict(label_tallies),index[start_index:nxt],tuple(runs),tuple(seq),
                            (start_rows,end),(idx+12*start_index,idx+12*nxt))
    require(nxt==nidx and pos==idx and total==nrows,'unconsumed primary resource')


def threshold_interval(cats):
    # Bounds follow from first >=T after appending atomically, not merely
    # comparing the aggregate maximum counts across regions.
    lo=1; hi=U32; closed=0
    for c in cats:
        if c.mode!=2:
            continue
        for j,(triple,runs) in enumerate(zip(c.entries,c.city_runs,strict=True)):
            group_n=triple[1]
            lo=max(lo,group_n-runs[-1][1]+1)
            if j+1<len(c.entries):
                hi=min(hi,group_n)
                closed+=1
    return (lo,hi),closed


def directory_stats(pdx, cats):
    proof={}
    for mode in (1,2):
        n=Counter()
        ids=sha256()
        for c in cats:
            if c.mode!=mode:
                continue
            ap,bp=c.payload_extent; ai,bi=c.directory_extent
            d,data,b=compile_primary(mode,c.wire_rows,start_offset=c.entries[0][2])
            require(d==pdx[ai:bi] and data==pdx[ap:bp],'recomputed primary bytes differ from stock')
            ids.update(c.code.to_bytes(4,'big'))
            ids.update(d)
            n['category_declared_row_count_diff']+=c.declared_rows!=len(c.wire_rows)
            n.update(c.label_tallies)
            n['rows']+=len(c.wire_rows)
            n['categories']+=1
            n['buckets']+=len(b)
            n['max_bucket_rows']=max(n['max_bucket_rows'], max(x.rows for x in b))
            n['multi_city_buckets']+=sum(x.cities>1 for x in b)
            n['bytes_of_reproduced_directory']+=len(d)
            n['bytes_of_reproduced_unchanged_payload']+=len(data)
        proof[str(mode)]=dict(n,rebuilt_category_and_directory_sha256=ids.hexdigest())
    iv,closed=threshold_interval(cats)
    return dict(modes=proof, observed_fit_interval=list(iv), nonfinal_mode2_boundaries=closed)


def mode_threshold_stats(cats):
    vectors={m:[] for m in (1,2)}
    for c in cats:
        cities=sum(len(runs) for runs in c.city_runs)
        vectors[c.mode].append((c.code,cities,len(c.wire_rows),c.declared_rows))
    lo=max(v[1] for v in vectors[1]); hi=min(v[1] for v in vectors[2])
    # Separate raw and declared POI totals. Neither is a universally valid
    # increasing threshold, irrespective of the distinct city candidate.
    return dict(largest_mode1_city_count=lo,smallest_mode2_city_count=hi,
                empirical_city_cutoff_interval=[lo+1,hi],
                city_count_800_probe_match=sum((cities>=800)==(m==2)
                    for m,vec in vectors.items() for _,cities,_,_ in vec),
                categories=len(cats),
                highest_mode1_actual_rows=max(v[2] for v in vectors[1]),
                lowest_mode2_actual_rows=min(v[2] for v in vectors[2]),
                highest_mode1_catalogue_rows=max(v[3] for v in vectors[1]),
                lowest_mode2_catalogue_rows=min(v[3] for v in vectors[2]),
                mode1_category_ids=[v[0] for v in vectors[1]],
                mode2_category_ids=[v[0] for v in vectors[2]])


def corpus(repo, actual, native=None):
    require(set(actual)==set(IDS),'all eight reviewed originals only; no CD_7190')
    proof={}
    for i in (TRAIN, *(j for j in IDS if j!=TRAIN)):
        p,c,pins=original_inputs(repo,i,actual[i])
        cats=list(stock_categories(p,c))
        if i==TRAIN:
            iv,closed=threshold_interval(cats)
            require(iv==(TARGET,TARGET) and closed>0,'BeNeLux calibration differs')
        proof[i]=pins|directory_stats(p,cats)|{'mode_flag_hypotheses':mode_threshold_stats(cats)}
        if native is not None:
            proof[i].update(native(i,cats,len(cty_table(c))))
    mode_h=[v['mode_flag_hypotheses'] for v in proof.values()]
    mk=Counter(x for v in mode_h for x in set(v['mode1_category_ids']))
    tk=Counter(x for v in mode_h for x in set(v['mode2_category_ids']))
    require(all(v['city_count_800_probe_match']==v['categories'] for v in mode_h),'chosen mode detector failed on held-out category')
    return dict(schema='mf005-pdx-primary-policy-v1',base_commit=BASE,
                category_mode_control=dict(threshold_800_probe_only=True,
                    feasible_inclusive_thresholds=[
                        max(v['largest_mode1_city_count']+1 for v in mode_h),
                        min(v['smallest_mode2_city_count'] for v in mode_h)],
                    category_codes_seen_in_both_modes=len(set(mk)&set(tk)),
                    invariant_row_count_cutoff_falsified=max(v['highest_mode1_actual_rows'] for v in mode_h)>=
                        min(v['lowest_mode2_actual_rows'] for v in mode_h),
                    total_categories=sum(v['categories'] for v in mode_h),
                    auto_mode_written=False),
                calibration_edition=TRAIN,held_out_editions=[j for j in IDS if j!=TRAIN],
                mode2_target_rows=TARGET,
                mode_selection_policy='not_established; caller must supply observed category mode',
                evidence_scope='primary grouping only; exact row data retained, no secondary policy derivation',
                originals=proof,full_pdx_written=False,author_release='NO_GO',
                native_file_open=False,real_provider=False)


def parse_references(values):
    pairs=dict((i,Path(p)) for i,p in (v.split('=',1) for v in values))
    require(len(pairs)==len(values),'duplicate edition ID')
    return pairs


if __name__=='__main__':
    a=ArgumentParser(description=__doc__)
    a.add_argument('repo',type=Path)
    a.add_argument('original',nargs='+',metavar='ID=ISO')
    o=a.parse_args()
    print(json.dumps(corpus(o.repo,parse_references(o.original)),sort_keys=True,indent=2))
