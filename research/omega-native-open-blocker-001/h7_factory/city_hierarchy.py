"""Compile proven hierarchy spans only. Explicit grouping is a lab hypothesis."""
from hashlib import sha256
from itertools import groupby
from struct import pack, unpack_from

from asc_stt_sections import city_names, compile_sections

FIELDS = ("cty_cny_ref_le16", "cny_self_stt_le16_pairs", "stt_self_le16", "asc_group_tags", "asc_name_stream", "asc_directory_be32", "cny_label_slots", "stt_label_slots")


def digest(data):
    return sha256(data).hexdigest()


def label_slots(labels, count):
    if type(labels) is not tuple or len(labels)!=count or any(
        type(label) is not bytes or not 1<=len(label)<=35 or
        any(not 32<=c<=126 for c in label) for label in labels
    ):
        raise ValueError("expected explicit bounded authored ASCII labels")
    return b"".join(label.ljust(36,b"\0") for label in labels)


def asc_record_fields(names):
    """Stock-matching internal fields on the eight controls, not a full ASC."""
    if type(names) is not tuple or not names or any(
        type(x) is not bytes or not x or x[0]<32 or b"\0" in x for x in names
    ):
        raise ValueError("expected nonempty ordinal-ordered city labels")
    directory=[0xffffffff]*26
    previous=b""
    high=ord("A")
    encoded=bytearray()
    for i,name in enumerate(names):
        if high<name[0]<=ord("Z"):
            directory[name[0]-ord("B")]=i
            high=name[0]
        lcp=next((j for j,(a,b) in enumerate(zip(previous,name)) if a!=b),min(len(previous),len(name)))
        # LCP 31/32 with remaining suffix is unattested in the reviewed originals.
        encoded.extend(bytes((lcp,))+name[lcp:] if 3<=lcp<=30 and lcp<len(name) else name)
        encoded.append(0)
        previous=name
    return bytes(encoded),pack(">26I",*directory)


def compile_hierarchy(cty, *, expected_cty_sha256, city_to_cny, cny_to_stt, cny_labels, stt_labels):
    names = city_names(cty)
    if digest(cty) != expected_cty_sha256:
        raise ValueError("CTY revision mismatch")
    if len(names) > 4 * 1024 * 1024 // 178 or any(
        unpack_from("<I",cty,94+178*i)[0] != i for i in range(len(names))
    ):
        raise ValueError("wrong CTY row ordinal")
    if (type(city_to_cny) is not tuple or type(cny_to_stt) is not tuple or
        len(city_to_cny) != len(names) or not 1 <= len(cny_to_stt) <= len(names) or
        any(type(x) is not int or not 0 <= x < len(cny_to_stt) for x in city_to_cny) or
        any(type(x) is not int or not 0 <= x < len(cny_to_stt) for x in cny_to_stt)
    ):
        raise ValueError("requires bounded explicit mappings, never inferred from city labels")
    if set(city_to_cny) != set(range(len(cny_to_stt))):
        raise ValueError("orphan CNY")
    runs = tuple((key,sum(1 for _ in rows)) for key,rows in groupby(cny_to_stt[j] for j in city_to_cny))
    if [key for key,_ in runs] != list(range(len(runs))):
        raise ValueError("STT groups must be dense contiguous runs in CTY order")
    tags, _, stt = compile_sections(cty,pinned_sha256=expected_cty_sha256,
                                                group_sizes=tuple(n for _,n in runs))
    names_encoded,directory=asc_record_fields(names)
    return dict(zip(FIELDS,(
        b"".join(pack("<H",v) for v in city_to_cny),
        b"".join(pack("<HH",i,v) for i,v in enumerate(cny_to_stt)),
        stt,tags,names_encoded,directory,label_slots(cny_labels,len(cny_to_stt)),label_slots(stt_labels,len(runs)),
    ),strict=True))
