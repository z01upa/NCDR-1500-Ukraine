"""Fresh H26 civic observation from private pinned archive; aggregates only."""
from pathlib import Path
from zipfile import ZipFile
import argparse
import sys
from address_source_022 import assess_snapshot,hx,canon,need
PIN="a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36"
XML="a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
def replay(path):
    with open(path,"rb") as f:
        from hashlib import file_digest
        need(file_digest(f,"sha256").hexdigest()==PIN,"wrong H26 archive")
    with ZipFile(path) as z:
        need(z.namelist().count("DUAL-SOURCE.osm")==1,"multiple source members")
        entry=z.getinfo("DUAL-SOURCE.osm")
        need(entry.file_size==91132112,"wrong private OSM extent")
        r=assess_snapshot(z.read(entry),expected_sha256=XML)
    return dict(scope="fresh aggregate H26 OSM observations, no address values or routes exported",
                source_archive_sha256=PIN,address_observations=r)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("private_exact_zip",type=Path)
    print(canon(replay(p.parse_args().private_exact_zip)).decode(),end="")
