"""Execute real H26 CLI negatives with only copied inputs; no output on failure."""
import argparse
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from pdx_author_projection_010 import CHAIN, GRAPH, MP0_READER, capsule_inputs
from pdx_pack_010 import SPECS, helper, json_bytes, need, sha


def run(repo, capsule, h26, mf002):
    d, manifest, held = capsule_inputs(capsule)
    mp = helper(repo, "readback_negative", pins={**SPECS, "readback_negative": MP0_READER})
    overwritten, old_meta, *_ = mp.archive_inputs(mf002)
    old_bytes = old_meta["MP0"]
    # The reader's archive_inputs returns an extent receipt in this slot;
    # use the exact proven manifest to recover the actual old MP0 bytes.
    from zipfile import ZipFile
    with ZipFile(mf002) as z:
        record = overwritten["resources"]["MP0"]
        old = z.read(mp.ZIP_ROOT + record["file"])
    need(sha(old) == mp.SOURCE and old_bytes["sha256"] == mp.SOURCE and
         sha(held["MP0"]) == GRAPH and old[69:] == held["MP0"][69:],
         "needed real stale same-body predecessor negative")
    script = Path(__file__).resolve().parent / "pdx_author_projection_010.py"
    checked = {}
    with TemporaryDirectory(prefix="pdx010-negatives-") as area:
        tmp = Path(area)
        scratch = tmp / "copy.NON_DRIVABLE"
        scratch.mkdir()
        # Only copies the inputs the actual command consumes, never the rest
        # of the prior capsule or anything older that is outside this profile.
        for folder in ("held", "private"):
            (scratch / folder).mkdir()
        shutil.copyfile(d / "RESOURCE-CHAIN-009.json", scratch / "RESOURCE-CHAIN-009.json")
        for r in held:
            shutil.copyfile(d / f"held/{r}.NON_DRIVABLE.lab", scratch / f"held/{r}.NON_DRIVABLE.lab")
        first = manifest["source_and_physical_s5_scope"]["private_shards"][0]["path"]
        # For the shard-mutation test the first changed shard aborts exhaustive
        # read before the later shard files are needed. We copy all to avoid
        # testing a missing-file error in place of the required wrong-key error.
        for item in manifest["source_and_physical_s5_scope"]["private_shards"]:
            shutil.copyfile(d / item["path"], scratch / item["path"])
        dest = tmp / "never.NON_DRIVABLE.pdx-source"
        argv = [sys.executable, "-B", str(script), "build", "--repo", str(repo), "--h26", str(h26),
                "--capsule", str(scratch), "--output", str(dest)]

        def reject(key, message, command=argv, output=dest):
            z = subprocess.run(command, capture_output=True, check=False)
            need(z.returncode != 0 and not z.stdout and message.encode() in z.stderr and
                 not output.exists(), "unexpected test success or wrong failure cause: " + key)
            checked[key] = {"exit_code": z.returncode, "cause": message, "output_created": False}

        path = scratch / "held/MP0.NON_DRIVABLE.lab"
        path.write_bytes(old)
        reject("stale_mp0_same_graph_body", "unexpected frozen member SHA-256")
        path.write_bytes(held["MP0"])
        shard = scratch / first
        before = shard.read_bytes()
        changed = bytearray(before)
        # A valid ASCII count character modifies the already pinned content;
        # no malformed JSON is needed for the revision-check contrast.
        at = next(i for i,b in enumerate(changed) if 48 <= b <= 57)
        changed[at] = (changed[at]-48+1) % 10 + 48
        shard.write_bytes(changed)
        reject("source_key_shard_changed", "unexpected frozen member SHA-256")
        shard.write_bytes(before)
        mistaken = argv.copy()
        mistaken[mistaken.index(str(h26))] = str(mf002)
        reject("other_valid_archive_as_h26_source", "not exact H26 source archive", mistaken)
        link = tmp / "link.NON_DRIVABLE"
        link.symlink_to(scratch, target_is_directory=True)
        mistaken = argv.copy()
        mistaken[mistaken.index(str(scratch))] = str(link)
        reject("aliased_capsule", "expected exact 009 H26 resource-chain", mistaken)
    return {"schema": "omega010-real-author-projection-negatives-v1", "release": "NO_GO",
            "immutable_resource_chain_009_sha256": CHAIN, "actual_009_mp0_sha256": GRAPH,
            "actual_stale_mf002_mp0_sha256": sha(old), "same_graph_body": True, "negative_controls": checked}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("repo","capsule","h26","mf002"):
        p.add_argument(f"--{arg}",type=Path,required=True)
    print(json_bytes(run(**vars(p.parse_args()))).decode("ascii"), end="")


if __name__ == "__main__":
    main()
