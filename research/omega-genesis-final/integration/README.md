# GENESIS FINAL 12 x 8 matrix
Use Python 3.12. Set PYTHONPATH to the directory containing genesis_media.py and the existing ODYSSEY media reader directory. Run:

    python3.12 matrix.py BASELINE_HEAD CANDIDATE_947b_DIR INPUT_ROOT MANIFEST
    python3.12 tests.py BASELINE_HEAD CANDIDATE_947b_DIR INPUT_ROOT MANIFEST

The manifest has CD_NNNN IDs, exact ISO hashes, and paths relative to INPUT_ROOT for the original image and independent extraction. The root/CD_NNNN.tsv fallback applies only to the pinned CD_7190 mixed map/update image with an overlapping extent rejected by the primary reader; this does not count as primary proof. A one-CD manifest can exercise the QA controls. Keep original images and raw extraction inventories private.

Original samples demonstrate presence only. The 947b build stages MP0, detached CTY and disabled ZONE.CFG only; no candidate resource has been accepted by the device. No optical image was generated.
