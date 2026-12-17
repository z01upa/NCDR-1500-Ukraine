from pathlib import Path
import runpy
import shutil
import sys
import tempfile

if __name__ == '__main__':
    verify = runpy.run_path(str(Path(__file__).with_name('check.py')))['verify']
    matrix, old, city, archive = map(Path, sys.argv[1:])
    verify(matrix, old, city, archive)
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        a, b, c = root/'old', root/'city', root/'archive'
        shutil.copytree(old, a)
        shutil.copytree(city, b)
        shutil.copyfile(archive, c)
        verify(matrix, a, b, c)
        tests = [a/'SINGLE_REVISION.json', a/'CTY.lab', a/'ZONE.CFG.disabled',
                 a/'Map.NON_DRIVABLE.mp0lab', *b.iterdir(), c]
        for p in tests:
            raw = p.read_bytes()
            p.write_bytes(bytes([raw[0]^1]) + raw[1:])
            try:
                verify(matrix, a, b, c)
            except ValueError:
                pass
            else:
                raise AssertionError(p.name)
            p.write_bytes(raw)
        verify(matrix, a, b, c)
        print('PASS: original and restored copies;', len(tests), 'one-bit substitutions rejected')
