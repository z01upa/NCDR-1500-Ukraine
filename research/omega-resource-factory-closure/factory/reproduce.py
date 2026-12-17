"""Rebuild the synthetic FEA fixture twice using only named Python sources.
Run: python3 -I -S reproduce.py path/to/fea [path/to/writer/modules]
No OEM, packaging, device, CID, or complete city compiler claims.
"""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import subprocess
import sys
import tempfile
import zlib


def require(ok, message):
    if not ok:
        raise ValueError(message)


def audit(blob):
    """Independent directory walk for this 2x2 control, not a general FEA reader."""
    start = 404
    streams = []
    for level in range(4):
        require(unpack_from(">II", blob, 124 + 76*level) == (2, 2), "grid")
        require(unpack_from(">I", blob, 172 + 76*level)[0] == start, "directory")
        rows = [unpack_from(">IIH", blob, start + 10*i) for i in range(5)]
        require(rows[0][0] == start + 50 and rows[-1][1:] == (0, 0), "boundary")
        require([r[2] for r in rows] == [1, 0, 1, 1 + int(level > 0), 0], "count")
        for (a, n, count), (b, _, _) in zip(rows, rows[1:]):
            require(a <= b <= len(blob) and n <= 65536, "extent")
            require(bool(count) == bool(n) == (b > a), "empty")
            if b-a != n:
                z = zlib.decompressobj()
                try:
                    raw = z.decompress(blob[a:b], n+1)
                except zlib.error as exc:
                    raise ValueError("stream") from exc
                require(len(raw) == n and z.eof and not z.unused_data, "stream")
                streams.append((a,b))
        start = rows[-1][0]
    require(start == len(blob) and streams, "tail or missing compressed control")
    return streams


def build(src, modules):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for name in ("cell_storage", "composition", "level_frame", "fea_records", "synthetic_fea"):
            filename = name + ".py"
            root = src if name == "synthetic_fea" else modules
            (work / filename).write_bytes((root / filename).read_bytes())
        bootstrap = ("import sys,runpy;sys.path.insert(0,'.');"
                     "runpy.run_path('synthetic_fea.py',run_name='__main__')")
        subprocess.run([sys.executable, "-I", "-S", "-B", "-c", bootstrap, "control.fea"],
                       cwd=work, env={}, stdout=subprocess.PIPE, timeout=20, check=True)
        return (work / "control.fea").read_bytes()


def main(src, modules=None):
    first, second = (build(src, modules or src) for _ in range(2))
    require(first == second, "non-repeatable synthetic build")
    streams = audit(first)
    for index, code in [(127, "grid"), (175, "directory"), (413, "count"),
                        (453, "boundary"), (streams[0][1]-1, "stream")]:
        bad = bytearray(first)
        bad[index] ^= 1
        try:
            audit(bad)
        except ValueError as exc:
            require(str(exc) == code, "unexpected rejection: " + str(exc))
        else:
            raise RuntimeError("accepted corruption: " + code)
    print("FEA synthetic: 2 clean source builds; 5 corruptions rejected;",
          len(first), "bytes;", len(streams), "compressed cells;", sha256(first).hexdigest())
    print("NO_GO: synthetic control only; no city build or native acceptance.")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))

