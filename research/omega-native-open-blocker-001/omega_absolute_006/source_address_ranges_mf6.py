
"""Check explicit numbered-range and relation evidence in frozen H26 OSM input.

This does not guess house sequences, city domains, road side, or access. It
never writes S8/S9, addresses, coordinates, or source IDs to its receipt.
"""
from argparse import ArgumentParser
from collections import Counter
from hashlib import file_digest
import json
from pathlib import Path
from xml.etree.ElementTree import iterparse
from zipfile import ZipFile

from pdx_secondary_mf6 import BASE,need

ARCHIVE='a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36'
SOURCE='a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741'


def census(source):
    q=iterparse(source,('start','end'))
    _,root=next(q)
    need(root.tag=='osm','expected complete canonical XML')
    depth=1
    count=Counter()
    ranges=Counter()
    roles=Counter()
    for ev,e in q:
        if ev=='start':
            depth+=1
            continue
        if depth==2:
            need(e.tag!='remark','incomplete OSM snapshot')
            if e.tag in ('node','way','relation'):
                count[e.tag]+=1
                pairs=[(t.attrib['k'],t.attrib['v']) for t in e.findall('tag')]
                tags=dict(pairs)
                need(len(tags)==len(pairs),'duplicate OSM tags')
                if tags.get('addr:housenumber'):
                    count['explicit_house_number_objects']+=1
                    count[f'explicit_house_number_{e.tag}']+=1
                if 'addr:interpolation' in tags:
                    ranges[f"{e.tag}:{tags['addr:interpolation']}"]+=1
                if e.tag=='relation' and tags.get('type') in ('street','associatedStreet'):
                    count[f"explicit_relation_{tags['type']}"]+=1
                    roles.update(x.get('role') for x in e.findall('member'))
            root.remove(e)
        depth-=1
    need(depth==0,'unconsumed XML')
    return dict(count),dict(ranges),dict(roles)


def probe(path):
    with path.open('rb') as f:
        need(file_digest(f,'sha256').hexdigest()==ARCHIVE,'wrong exact H26 archive')
    with ZipFile(path) as z:
        with z.open('DUAL-SOURCE.osm') as f:
            need(file_digest(f,'sha256').hexdigest()==SOURCE,'wrong H26 source snapshot')
        with z.open('DUAL-SOURCE.osm') as f:
            count,tags,roles=census(f)
    return {'schema':'mf006-explicit-address-source-lanes-v1','base_commit':BASE,
            'archive_sha256':ARCHIVE,'osm_sha256':SOURCE,'counts':count,
            'explicit_interpolation_tags_by_object_type':tags,
            'explicit_street_relation_roles':roles,'private_objects_exported':False,
            'no_range_generated_or_inferred':True,'s8_emitted':0,'iof_il_emitted':0,
            'physical_access_observed':False,'release':'NO_GO'}


if __name__=='__main__':
    p=ArgumentParser(description=__doc__);p.add_argument('input_zip',type=Path)
    print(json.dumps(probe(p.parse_args().input_zip),sort_keys=True,indent=2))

