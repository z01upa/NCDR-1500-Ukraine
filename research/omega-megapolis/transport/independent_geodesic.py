"""Compare two independent algorithms on pinned original consecutive OSM vertices."""
import hashlib,json
from pathlib import Path
import sys
from pyproj import Geod, __version__
from lab_metric import source_lengths
from vincenty import metres

def main():
    source,report=map(Path,sys.argv[1:])
    raw=source.read_bytes()
    record=json.loads(report.read_bytes())['report']['source']
    g=Geod(ellps='WGS84')
    old=source_lengths(raw,record,metres)
    def karney(a,b):
        return g.inv(float(a[0]),float(a[1]),float(b[0]),float(b[1]))[2]
    independent=source_lengths(raw,record,karney)
    assert old.keys()==independent.keys()
    expected=lambda mm:(mm*3937+600000)//1200000
    diff=[abs(mm-independent[k]) for k,mm in old.items()]
    words=sum(expected(mm)!=expected(independent[k]) for k,mm in old.items())
    print(json.dumps(dict(source_sha256=hashlib.sha256(raw).hexdigest(),
       edges=len(old),algorithm_1='Vincenty WGS84',algorithm_2='PROJ geodesic WGS84',
       pyproj=__version__,millimetre_values_different=sum(i!=0 for i in diff),
       max_absolute_rounded_mm_difference=max(diff),experimental_s5_words_different=words,
       native_units_confirmed=False,release='NO_GO'),indent=2,sort_keys=True))

if __name__=='__main__':main()
