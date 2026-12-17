# Read-only optical inventory (ODYSSEY)

The two archived Python modules are byte-identical to the laboratory package. primary_tree.py inventories a strict 2048-byte ISO9660 primary tree. optical_paths.py independently reconciles Type L/M path indexes and optional duplicates against that tree. Neither writes media, authenticates the OEM reference, proves DBVersion nor certifies compatibility. Strict parser limits are diagnostic, not claimed Siemens requirements.

Detached unit tests: run `python3 -B -m unittest -v test_optical_paths` in this directory. TESTS.log records the archived six-test pass; no new test execution is claimed by this publication. An existing lawful ISO can be inspected read-only with `python3 -B optical_paths.py /path/to/reference.iso`; the archived report marks this live-file path untested. Keep original images and any private inspection output local. No reference image or media builder is supplied. RELEASE remains NO_GO.

Source archive SHA-256: 70346d51bdf78e426700f3a01a2c4d56ed87ad1668e0286c999697d09b96620c.
