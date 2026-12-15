# Optical-sector check (read-only)

ECMA-130 Mode 1 reference: https://ecma-international.org/publications-and-standards/standards/ecma-130/
The separate Mode 2 branch handles only XA Form 1, not all CD formats.

    python3 integrity.py /path/to/authorized-track.bin --mode 1 --index01 0
    python3 -m unittest discover -v

Supply the known index from the real track/session metadata; the example
0 is not an inferred value. Inspect reports EDC and P/Q ECC error categories
and SHA-256 over the exact tested window. This checks a capture, not disc
authenticity, BIOS compatibility, native catalog registration or CID.
No DISK write, ISO builder, or compatible physical media was claimed.
