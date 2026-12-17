"""Export the pinned Kharkiv lab FEA to a standalone HTML viewer; not for navigation."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from inner_audit import audit
from level_frame import validate

PIN = '53bb0b33e7831c51dd5c62795bdb53f6ddca5b7e71c3d3031b0b53ab166c1054'
COUNTS = (109820, 17534, 10440, 7395)
INPUT_SIZE = 1694323
MARKER = '<!--OMEGA_DATA-->'

def extract(raw):
    if len(raw) != INPUT_SIZE or sha256(raw).hexdigest() != PIN:
        raise ValueError('FEA SHA-256 differs from the admitted Kharkiv 9/12 revision')
    scale_keys = validate(raw)
    decoded = audit(raw, geometry=True)
    if tuple(r['records'] for r in decoded) != COUNTS:
        raise ValueError('unexpected level inventory')
    levels = []
    for row in decoded:
        lines = []
        for _, features in row['geometry']:
            for kind, _, _, _, _, label, points in features:
                if kind not in range(20, 27) or label:
                    raise ValueError('only the reviewed road-only profile is supported')
                lines.append([v for point in points for v in point])
        if len(lines) != row['records']:
            raise ValueError('incomplete readback')
        levels.append(lines)
    return {'schema':'omega-offline-road-preview-1','sha256':PIN,'levels':levels,
            'scale_keys':scale_keys,'counts':COUNTS}

def export(source, output):
    if not source.is_file() or source.stat().st_size != INPUT_SIZE:
        raise ValueError('wrong input type or FEA extent')
    if output.suffix.lower() != '.html':
        raise ValueError('output must be .html')
    data = extract(source.read_bytes())
    text = (HERE/'offline_view.template.html').read_text(encoding='utf-8')
    if text.count(MARKER) != 1:
        raise ValueError('viewer template mismatch')
    payload = json.dumps(data,separators=(',',':')).replace('<','\\u003c')
    with output.open('x',encoding='utf-8',newline='\n') as stream:
        stream.write(text.replace(MARKER,payload))
    return {'scope':'LABORATORY_DESKTOP_PREVIEW_ONLY','native_accepted':False,
            'release':'NO_GO','source_sha256':PIN,'counts':COUNTS}

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source',type=Path)
    parser.add_argument('output',type=Path)
    a = parser.parse_args()
    try:
        print(json.dumps(export(a.source,a.output),sort_keys=True))
    except (OSError,ValueError) as e:
        parser.exit(2,f'NO_GO: {e}\n')
