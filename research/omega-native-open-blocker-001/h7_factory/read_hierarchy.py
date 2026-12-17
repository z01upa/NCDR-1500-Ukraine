"""Independent reader of detached H7 spans; does not import H5/H7 encoders."""
import hashlib
import struct
from itertools import groupby


def checked(condition, message):
    if not condition:
        raise ValueError(message)


def read_labels(value,count):
    checked(len(value)==count*36,"bad label slot extent")
    out=[]
    for i in range(0,len(value),36):
        raw,sep,padding=value[i:i+36].partition(b"\0")
        checked(sep and raw and not any(padding) and all(32<=c<=126 for c in raw),"invalid label slot")
        out.append(raw)
    return tuple(out)


def trace(cty, expected_cty_sha256, parts):
    checked(hashlib.sha256(cty).hexdigest()==expected_cty_sha256,"wrong pinned CTY")
    checked(94 <= len(cty) <= 4*1024*1024 and cty[:8]==b"SIEMENS\0","bad CTY prefix")
    kind,count,total=struct.unpack_from("<HII",cty,84)
    checked(kind==3 and count>0 and total==len(cty)==94+178*count,"bad CTY dimensions")
    checked(type(parts) is dict and set(parts)=={
        "cty_cny_ref_le16","cny_self_stt_le16_pairs","stt_self_le16","asc_group_tags","asc_name_stream", "asc_directory_be32", "cny_label_slots", "stt_label_slots"
    } and all(type(p) is bytes for p in parts.values()),"malformed fragment inventory")
    city_refs=parts["cty_cny_ref_le16"]
    countries=parts["cny_self_stt_le16_pairs"]
    stt=parts["stt_self_le16"]
    tags=parts["asc_group_tags"]
    text=parts["asc_name_stream"]
    checked(len(city_refs)==2*count and len(tags)==count and text.endswith(b"\0") and
          len(text)<=36*count,"bad city fragment dimensions")
    checked(4 <= len(countries) <= 4*count and len(countries)%4==0 and
          2<=len(stt)<=2*count and len(stt)%2==0,"bad group fragment dimensions")
    groups=len(stt)//2
    cny_count=len(countries)//4
    local_labels=read_labels(parts["cny_label_slots"],cny_count)
    group_labels=read_labels(parts["stt_label_slots"],groups)
    cny={}
    for i,(self_id,target) in enumerate(struct.iter_unpack("<HH",countries)):
        checked(self_id==i and target<groups,"invalid CNY ordinal or STT target")
        cny[i]=target
    for i,(self_id,) in enumerate(struct.iter_unpack("<H",stt)):
        checked(i==self_id,"invalid STT ordinal")
    tag_groups=[]
    for run,(tag,rows) in enumerate(groupby(tags)):
        checked(tag==run%256 and run<groups,"ASC run tag is not its ordinal mod 256")
        tag_groups.extend(run for _ in rows)
    checked(len(set(tag_groups))==groups,"missing STT groups")
    records=text[:-1].split(b"\0")
    checked(len(records)==count,"bad ASC name count")
    prev=b""
    paths=[]
    initial_ordinals={}
    checked(len(parts["asc_directory_be32"])==104,"invalid ASC directory extent")
    seen=set()
    for i,(tag_group,(ref,),row) in enumerate(zip(tag_groups,struct.iter_unpack("<H",city_refs),records,strict=True)):
        at=94+178*i
        want,sep,_=cty[at+34:at+70].partition(b"\0")
        checked(int.from_bytes(cty[at:at+4],"little")==i and sep and want and row,"invalid CTY ordinal/name")
        if row[0]<32:
            checked(0<row[0]<=len(prev),"invalid ASC prefix length")
            prev=prev[:row[0]]+row[1:]
        else:
            prev=row
        checked(prev==want,"ASC / CTY name mismatch")
        if 66<=want[0]<=90:
            initial_ordinals.setdefault(want[0],i)
        checked(ref in cny and cny[ref]==tag_group,"dangling CTY → CNY → STT → ASC")
        paths.append((i,ref,tag_group,local_labels[ref].decode("ascii"),group_labels[tag_group].decode("ascii")))
        seen.add(ref)
    # Independent directory rule: an initial is retained iff its first row
    # precedes the first row of every observed lexicographically greater initial.
    words=struct.unpack(">26I",parts["asc_directory_be32"])
    for slot,word in enumerate(words):
        letter=slot+66
        i=initial_ordinals.get(letter)
        expected=(i if i is not None and all(j>i for b,j in initial_ordinals.items() if b>letter)
                  else 0xffffffff)
        checked(word==expected,"invalid ASC directory boundary")
    checked(len(seen)==len(cny),"unreferenced CNY")
    return tuple(paths)
