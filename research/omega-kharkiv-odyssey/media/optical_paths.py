"""Strict cross-check of primary ISO9660 Type L/M path indexes vs directory tree.
Requires prior primary_tree.py on PYTHONPATH only for read_image(). No media writes.
"""
import os, stat, hashlib, struct, json, sys

def check(condition, msg):
    if not condition:
        raise ValueError(msg)

def index(raw, endian):
    fmt = struct.Struct(endian+"BBIH")
    rows, names, paths = [], set(), [""]
    pos = 0
    while pos < len(raw):
        check(pos+8 <= len(raw) and len(rows)<8000, "entry bounds")
        n, attrs, lba, parent = fmt.unpack_from(raw, pos)
        pos += 8
        check(n and not attrs and pos+n+(n%2)<=len(raw), "length or unsupported extended attributes")
        name=raw[pos:pos+n]
        pos += n
        if n%2:
            check(raw[pos]==0, "padding")
            pos += 1
        if not rows:
            check(name==b'\0' and parent==1, "bad root")
            path="/"
        else:
            check(0<parent<len(paths), "invalid parent")
            check(all(32<=b<=126 and b not in b'/\\;' for b in name) and name not in (b'.',b'..'), "bad directory")
            path=paths[parent].rstrip('/')+'/'+name.decode('ascii')
        check(path not in names and path.count('/')<=16, "duplicate or depth")
        names.add(path)
        paths.append(path)
        rows.append((path,parent,lba))
    check(rows, "empty index")
    return rows

def crosscheck(tables, nodes):
    check({'L','M'}<=tables.keys()<= {'L','M','L2','M2'}, "missing or unexpected table")
    refs=index(tables['L'],'<')
    for kind, raw in tables.items():
        if kind!='L':
            check(index(raw,'<' if kind.startswith('L') else '>')==refs, "index copies disagree")
    expected={k:v['lba'] for k,v in nodes.items() if v['kind']=='directory'}
    check({path:lba for path,parent,lba in refs}==expected, "primary tree mismatch")
    return dict(directories=len(refs),table_sha256={k:hashlib.sha256(v).hexdigest() for k,v in tables.items()},
                status="PRIMARY_PATH_TOPOLOGY_MATCH_ONLY",release=False)

def read_image(path):
    import primary_tree as tree
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        before=os.fstat(fd)
        check(stat.S_ISREG(before.st_mode),"regular file only")
        result=tree.enumerate_primary(f,before.st_size)
        sector=next(d['lba'] for d in result['descriptors'] if d['type']==1)
        pvd=tree.read_at(f,sector*2048,2048)
        size=tree.dual(pvd,132,4)
        check(0<size<=8000*264, "unsupported path table size")
        tables={}
        for i,key in enumerate(('L','L2','M','M2')):
            lba=struct.unpack_from('<I' if i<2 else '>I',pvd,140+i*4)[0]
            if lba:
                tables[key]=tree.read_at(f,lba*2048,size)
        result['path_topology']=crosscheck(tables,result['nodes'])
        after=os.fstat(fd)
        check(all(getattr(before,k)==getattr(after,k) for k in ('st_size','st_ctime_ns','st_mtime_ns')), "changed during read")
        return result

if __name__=='__main__':
    print(json.dumps(read_image(sys.argv[1]),indent=2))
