"""Independent undirected incidence oracle; no turn or access assertions."""
# Cross parcel endpoint A=(parcel 0,node 12) and B=(parcel 1,node 35).
A=(0,12)
B=(1,35)
EDGES={100:(A,B)}
EDGES.update({101+i:(A,(0,i)) if i%2 else ((0,i),A) for i in range(6)})
EDGES.update({201+i:(B,(1,i)) if i%2 else ((1,i),B) for i in range(6)})
EXPECTED={A:{(100,0),(101,1),(102,0),(103,1),(104,0),(105,1),(106,0)},
          B:{(100,1),(201,1),(202,0),(203,1),(204,0),(205,1),(206,0)}}

def check(actual):
    for k,want in EXPECTED.items():
        items=list(actual[k])
        if len(items)!=len(want) or set(items)!=want:
            raise ValueError(f"incidence mismatch on {k}: missing={want-set(items)}, unexpected={set(items)-want}")
