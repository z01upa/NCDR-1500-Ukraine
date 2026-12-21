# WIN-025-FP: pinned offline edition reads

**Scope:** a host application reading ordinary files. Does not start Windows CE, provide W32A, mount CDFS, register a region, implement OEM authentication, or grant release permission. Keep **BLOCKER 001 / NO_GO**. A content hash proves equality of bytes, not their OEM path at runtime.

## Inputs and API

Linux/POSIX Python 3.11+. A trusted local directory, an externally pinned UTF-8 JSON manifest, and explicitly authorized resource bytes. Every list member has a distinct logical key and relative path, length and SHA-256. Kind is either `authored-lab` or `licensed-original-offline`; declaring a kind does **not** establish a licence. Edition identity for callbacks is **(manifest SHA-256, key)**, not basename or edition label. The digest must come from independently trusted evidence. This format does not determine or guarantee that the manifest contains every necessary role.

`Provider(root, manifest, pin)` is a context manager. `p.open(key)` returns an independent, bounded read-only snapshot; use its context manager to release temporary disk immediately. `read(n)` takes 0..8 MiB per call, returns at most the remaining logical bytes, and returns empty bytes at EOF. `seek(offset)` takes an absolute byte position in [0, size]. `tell()` reports the independent cursor. Every new open re-verifies the actual bytes and entire size; changed content cannot leak through a previous, already-verified open. A missing key raises FileNotFoundError. Invalid manifest, extent or data fails closed. Symlink components below the given root and non-regular files are refused. The caller controls the root's ancestor directories and trust anchor. This is not a general filesystem sandbox.

Full verification costs one complete read and a private disk-backed snapshot per open, up to two copies of the *largest member* for sequential edition audit. Snapshot location follows TMPDIR; for large sources use a private, adequately sized disk. Resource copy and independent comparison are streamed with bounded buffers, not one heap allocation for the file. No daemon or mount point. Failure leaves existing source and prior editions unchanged. Manifests are bounded to 4 MiB; resource files are not subject to that limit. Raw or restricted bytes must never be attached to a public report. Only digests, counts and metadata leave the local replay.

## Reproduce

From this directory, with `BASE` set to a clean source checkout containing the independently pinned O17/O21 material:
```sh
python3 -B -Werror -m unittest discover -v -s . -p 'test_offline_provider.py'
# Owner-authorized original ISO only, never generate or mount an acceptance ISO.
# PRIVATE_TEMP and TMPDIR are private directories with sufficient space.
python3 -B replay_provider.py --base "$BASE" --private-temp "$PRIVATE_TEMP" \
    --iso "$OWNED_CD7184" --swiss > private-replay.json
cmp private-replay.json OFFLINE-READBACK.json
# If the DB members are already available, no disc image or extraction is needed:
python3 -B offline_provider.py verify "$LOCAL_DB" BENELUX-CD7184-DB.json \
    --pin 6204fc603153f40e7f8d45c52ee90cca84dedf065fbb26bcbe7425a582ad5152
```

`probe ROOT MANIFEST KEY --pin PIN` verifies only the selected member. `verify` rejects a single mismatch and emits no positive receipt for the edition. Directory inputs are not enumerated; only the pinned members are inspected. Other files in that directory are not accepted as members.

## Actual O25 offline evidence

* Original BeNeLux CD7184: the local ISO itself matched the whole-media SHA-256. Its 23 DB files were staged using previously pinned extents, then each was compared across two fresh, complete adapter opens. **263,696,013 logical bytes**, not counting the second pass as unique content. The new readback used the old independent digest oracle, not an invented manifest derived from these staged bytes. No proprietary bytes in this deliverable. No hardware.
* Original EUZ.MP0: two opens of **30,281,958 bytes** matched the separate inventory digest (`73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e`). `--swiss` consumes the two repository-pinned split ZIP parts locally; Info-ZIP and Python's zipfile verify the ordinary archive. The resource is not the BeNeLux MP0.
* An unmodified historical compiler regenerated both Terrace-12 physical layouts and matched the two prior raw MP0 digests. The same adapter verified both authored editions and rejected B's bytes under A's pin. A separate 6,663-byte **authored** fixture exercises 64+6,599, corruption outside the first 64 bytes, EOF, changed length, symlinks, re-open and closed handles. This fixture is not the ROM font.
* Actual CE ROM observations this pass: **0**. The pinned font hash in W32A-ACCEPTANCE.json remains the offline O21 reference. Native handles, mounts, registered regions, route calculations and Atlas frames observed: **0**. No new native criteria.

The seven new adapter tests are separate from the three historical project-preparation tests and twelve historical host-client controls. Do not add those repetitions to historical counts. For genuine OEM requirements, see the three separate acceptance JSONs and the [authorized lab handoff](EXTERNAL-LAB-PACKAGE/README.md).
