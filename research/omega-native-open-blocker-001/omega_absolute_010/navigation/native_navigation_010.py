"""Replay pinned native offline navigation components; no device I/O or route."""
from argparse import ArgumentParser
import json
from pathlib import Path
import sys

from author_turn_hold_010 import run_author_hold
from native_address_chain_010 import run_addresses
from turn_filter_010 import BASE, IMG, filehash, need, run_turns


def main():
    import pypcode
    if sys.flags.optimize or sys.version_info[:2]!=(3,12) or pypcode.__version__!="3.3.3":
        raise SystemExit("Use Python 3.12 with PyPcode 3.3.3 without -O")
    p=ArgumentParser(description=__doc__)
    for name in ("repo","decoded","modules","original"):
        p.add_argument("--"+name,required=True,type=Path)
    p.add_argument("--author-baseline",type=Path)
    p.add_argument("--author-s10",type=Path)
    a=p.parse_args()
    need((a.author_baseline is None)==(a.author_s10 is None), "pass both exact author revisions or neither")
    need(filehash(a.decoded/"addressed_image.bin")==IMG,"wrong exact addressed ROM image")
    # No partial positive receipt if any dependent stage errors.
    turns=run_turns(a.repo,a.modules,a.original)
    addresses=run_addresses(a.repo,a.modules,a.original)
    author=(run_author_hold(a.repo,a.modules,a.author_baseline,a.author_s10)
            if a.author_baseline else None)
    print(json.dumps({"schema":"omega-absolute-010-native-navigation-components-v1",
                       "base_commit":BASE,"status":"BLOCKER 001 / NO_GO",
                       "unchanged_addressed_ROM_sha256":IMG,
                       "original_address_chain":addresses,
                       "original_turn_filter":turns,"author_turn_hold":author,
                       "observed_actual_route":False,"actual_live_transport_and_colocation":False,
                       "historical_end_to_end_gates_promoted":0}, sort_keys=True,indent=2))


if __name__=="__main__":
    main()
