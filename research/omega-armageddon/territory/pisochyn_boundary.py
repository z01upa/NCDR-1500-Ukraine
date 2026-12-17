"""Extract the pinned Pisochyn settlement ring; not the territorial hromada."""
from hashlib import sha256
import json
from pathlib import Path
import sys
import osmium
from shapely.geometry import shape

ID=3559942
VERSION=35
PIN='6379bc4721b450c8ac3eb7f563b3b714b0630b0ede1fd214cd7e5b00565fe58a'
IDENTITY=f'osm:relation/{ID}@{VERSION}'
BOUNDARY_PIN='3b30b87c9a9cf9907bd459d6ca1033a5e4f64c8065cfcdec8ddbec533d09023e'

def read(source):
    areas=[]
    class Handler(osmium.SimpleHandler):
        def area(self,a):
            if a.from_way() or a.orig_id()!=ID:
                return
            if (a.version!=VERSION or a.tags.get('name')!='Пісочин'
                    or a.tags.get('admin_level')!='8' or a.tags.get('boundary')!='administrative'):
                raise ValueError('different relation version or settlement type')
            areas.append(osmium.geom.GeoJSONFactory().create_multipolygon(a))
    Handler().apply_file(str(source),locations=True,idx='flex_mem')
    if len(areas)!=1 or sha256(areas[0].encode()).hexdigest()!=PIN:
        raise ValueError('complete reviewed ring differs')
    geometry=json.loads(areas[0])
    poly=shape(geometry)
    if not poly.is_valid or poly.area<=0 or len(poly.geoms)!=1 or len(poly.geoms[0].exterior.coords)!=409:
        raise ValueError('invalid settlement polygon')
    return {'type':'FeatureCollection','features':[{'type':'Feature','geometry':geometry,
            'properties':{'scope':'settlement','settlement_name':'Пісочин',
                          'source_id':IDENTITY,'geometry_sha256':PIN}}]}

if __name__=='__main__':
    source,out=map(Path,sys.argv[1:])
    with out.open('x',encoding='utf-8') as f:
        json.dump(read(source),f,ensure_ascii=False,sort_keys=True)
        f.write('\n')
