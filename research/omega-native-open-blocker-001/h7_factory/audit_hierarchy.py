"""Pinned original-media checks and leave-one-region-out discrimination."""
from collections import Counter
from hashlib import file_digest
from itertools import groupby
from pathlib import Path
import json
import sys
from struct import unpack_from

from audit_original_headers import ISOS, directory, entry, need, read, resource
from city_hierarchy import asc_record_fields


def counters(d, *, keep_links=False):
    asc,cty,cny,stt=(d[k] for k in ("ASC","CTY","CNY","STT"))
    cities=(len(cty)-94)//178
    need(len(cty)==94+178*cities and len(cny)%174==94 and len(stt)%114==94,"fixed record extents")
    need(len(asc)==198+cities+unpack_from("<I",asc,90)[0],"ASC extent")
    crows=[cny[p:p+174] for p in range(94,len(cny),174)]
    srows=[stt[p:p+114] for p in range(94,len(stt),114)]
    need(len(crows)==unpack_from("<I",cny,86)[0] and len(srows)==unpack_from("<I",stt,86)[0],"counts")
    lower=[unpack_from("<HH",row) for row in crows]
    upper=[unpack_from("<H",row)[0] for row in srows]
    need(all(i==a and b<len(upper) for i,(a,b) in enumerate(lower)) and
         upper==list(range(len(upper))),"local CNY/STT ordinal")
    for rows,offset in ((crows,30),(srows,24)):
        for row in rows:
            name,sep,pad=row[offset:offset+36].partition(b"\0")
            need(name and sep and not any(pad),"name padding")
    need(not any(any(row[4:30]+row[66:]) for row in crows),"CNY other spans not zero")
    need(not any(any(row[2:24]+row[61:]) for row in srows),"STT other spans not zero")
    parts=asc[198+cities:].split(b"\0")
    need(len(parts)==cities+1 and not parts[-1],"ASC names")
    counter=Counter()
    tag_runs=[(k,sum(1 for _ in rows)) for k,rows in groupby(asc[198:198+cities])]
    need(len(tag_runs)==len(upper),"ASC/STT group count")
    run_iter=(j for j,(_,n) in enumerate(tag_runs) for _ in range(n))
    stored_offsets=set()
    initial={}
    prev=b""
    prev_group=-1
    cursor=0
    cny_refs=set()
    city_names=[]
    source_cny=[]
    groups_per_tag=Counter(j&255 for j in upper)
    for i,(group,record) in enumerate(zip(run_iter,parts[:-1],strict=True)):
        at=94+178*i
        self_id,cny_id=unpack_from("<II",cty,at)
        want=cty[at+34:at+70].partition(b"\0")[0]
        need(self_id==i and cny_id<len(lower) and record and want,"CTY identity")
        cny_refs.add(cny_id)
        city_names.append(want)
        source_cny.append(cny_id)
        tag=asc[198+i]
        counter["ambiguous_asc_tag_rows"]+=groups_per_tag[tag]>1
        counter["stt_tag_errors"]+=tag!=(lower[cny_id][1]&255)
        counter["cny_tag_errors"]+=tag!=(cny_id&255)
        counter["stt_full_tag_errors"]+=tag!=lower[cny_id][1]
        counter["asc_run_stt_errors"]+=group!=lower[cny_id][1]
        stored_offsets.add(cursor)
        cursor+=len(record)+1
        first=record[0]
        if first<32:
            need(0<first<=len(prev),"ASC prefix")
            counter["prefix_rows"]+=1
            counter["prefix_rows_cross_group"]+=group!=prev_group
            decoded=prev[:first]+record[1:]
        else:
            lcp=next((j for j,(a,b) in enumerate(zip(prev,record)) if a!=b),min(len(prev),len(record)))
            counter["literal_with_long_prefix"]+=lcp>=3
            decoded=record
        counter["name_errors"]+=decoded!=want
        initial.setdefault(want[0],i)
        prev=decoded
        prev_group=group
    need(cny_refs==set(range(len(lower))),"orphan CNY")
    slots=unpack_from(">26I",asc,94)
    for i,v in enumerate(slots):
        first=initial.get(0x42+i)
        if v==0xffffffff:
            counter["empty_directory_slots_with_initial"]+=first is not None
        else:
            counter["populated_directory_slots"]+=1
            counter["directory_initial_ordinal_errors"]+=v!=first
            counter["directory_not_name_byte_offset"]+=v not in stored_offsets
    new_labels,new_directory=asc_record_fields(tuple(city_names))
    need(new_labels==asc[198+cities:],"authored ASC label projection differs")
    need(new_directory==asc[94:198],"authored ASC directory projection differs")
    counter["asc_directory_words_reproduced"]=len(slots)
    counter["asc_label_rows_exactly_reproduced"]=cities
    result=dict(counter,city_rows=cities,cny_rows=len(lower),stt_rows=len(upper))
    return (result,source_cny,lower,asc[198:198+cities]) if keep_links else result


def inspect(identifier,path, *, keep_links=False):
    with Path(path).open("rb") as f:
        need(file_digest(f,"sha256").hexdigest()==ISOS[identifier],"not the pinned original")
        pvd=read(f,32768,2048)
        db=directory(f,directory(f,entry(pvd[156:]))["DB"])
        types={name.rsplit(".",1)[-1]:extent for name,extent in db.items()}
        return counters({k:resource(f,types[k],True)[0] for k in ("CTY","CNY","STT","ASC")}, keep_links=keep_links)


def leave_one_out(rows):
    hypotheses=("stt_tag_errors","cny_tag_errors","stt_full_tag_errors","asc_run_stt_errors")
    return {holdout:{"retained_by_seven":[h for h in hypotheses if all(
             r[h]==0 for k,r in rows.items() if k!=holdout)],
             "held_out_mismatches":{h:r[h] for h in hypotheses}}
            for holdout,r in rows.items()}


def main():
    pairs=dict(x.split("=",1) for x in sys.argv[1:])
    need(set(pairs)==set(ISOS) and len(sys.argv)==9,"eight ID=/path pairs required")
    payload={n:inspect(n,pairs[n],keep_links=True) for n in sorted(pairs)}
    result={digit:p[0] for digit,p in payload.items()}
    mixed={}
    for actual,(_,refs,_,tags) in payload.items():
        for wrong,(_,_,parents,_) in payload.items():
            if actual==wrong:
                continue
            fail=sum(ref>=len(parents) or (parents[ref][1]&255)!=tag for ref,tag in zip(refs,tags,strict=True))
            need(fail>0,"unexpectedly compatible foreign CNY")
            mixed[f"{actual}<-{wrong}"]=fail
    print(json.dumps({"regional":result,"leave_one_region_out":leave_one_out(result),
                      "foreign_cny_incorrect_city_rows":mixed},indent=2,sort_keys=True))


if __name__=="__main__":
    main()
