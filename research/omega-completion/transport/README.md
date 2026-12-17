Source-only comparison, © OpenStreetMap contributors (ODbL): https://www.openstreetmap.org/copyright .
Source conventions: https://wiki.openstreetmap.org/wiki/Relation:restriction and https://wiki.openstreetmap.org/wiki/Key:oneway .
Run with the PRIORITY transport directory on PYTHONPATH:
    python3 -B classify.py CIVIL.osm GEOMETRY_RECEIPT CONFLUENCE_RECEIPT OMISSIONS.csv PRIORITY_TURNS.json
    python3 -B -m unittest test_classify
Inputs in UNIFICATION audit order, pinned by slots.run and source digest. Compare stdout to CLASSIFIED.json.

Exact incidence is keyed by source node and (way, segment), not coordinates. The comparison includes omitted edges. Each of 50 previous source-turn witnesses agrees on relation id/version, rule, via and both exact arm sets. Additional 16 are not direct arm hits; a via-only hit can still affect movements (especially only_*). Direction counts cover all 66 relations, not edges. Opposed means at least one named arm goes against explicit oneway; a prohibition may be redundant. No inference of a grant from a consistent pair, no access defaults, no automatic rejection for missing tags, no claim of current accessibility or native routing. These are not additions to the map.
