#!/usr/bin/env python3
"""Build/relink all eight combinations of three independent public QEMU changes.
Runs only authored SH-4 guests, not the Siemens OS/ROM. Supply a fresh empty workdir."""
import argparse, hashlib, importlib.util, json, os, subprocess, sys, tempfile, time
from pathlib import Path

def run(argv,**k): return subprocess.run(list(map(str,argv)),check=True,**k)
def sha(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def mod(name,path):
    s=importlib.util.spec_from_file_location(name,path); m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main(a):
    o=a.output; w=a.work;p=a.base/'research/omega-native-open-blocker-001'
    if not o.is_dir() or list(o.iterdir()): raise ValueError('use an empty output directory')
    t=w/'qemu.tar.xz'
    if sha(t)!='7997a86f528bfe016c4f6446a2a991e86ac66d5e7d45824109b561c4a18e997a':raise ValueError('source SHA')
    run(['tar','xf',t],cwd=o); src=o/'qemu-11.1.4'; build=o/'b';build.mkdir()
    files=[p/'omega_absolute_019/platform/qemu-tmu-pending-candidate.patch',p/'omega_absolute_021/platform/sh4-ptea-readback.patch',p/'omega_absolute_021/platform/sh4-array2-tc-readback.patch']
    env=os.environ.copy()
    env['LD_LIBRARY_PATH']=str(w/'sysroot/usr/lib/x86_64-linux-gnu')
    env['PKG_CONFIG_SYSROOT_DIR']=str(w/'sysroot')
    env['PKG_CONFIG_LIBDIR']=':'.join(str(w/'sysroot'/d) for d in ('usr/lib/x86_64-linux-gnu/pkgconfig','usr/share/pkgconfig'))
    env['PATH']=':'.join((str(w/'tools/bin'),str(w/'sysroot/usr/bin'),env['PATH']))
    os.environ.update(env)
    irq=mod('irq',p/'omega_absolute_020/platform/irq_ab_020.py'); mon=irq.load_helpers(a.r19)
    mm=mod('mm',p/'omega_absolute_021/platform/check_021.py')
    states=['111','011','001','101','100','000','010','110']; prior='000'
    runs={}
    started=time.monotonic()
    for i,bits in enumerate(states):
        for n,(before,after) in enumerate(zip(prior,bits)):
            if before!=after:
                with files[n].open('rb') as f: run(['patch','--batch','--fuzz=0',*([] if after=='1' else ['-R']),'-p1'],cwd=src,stdin=f,stdout=sys.stderr)
        if i==0:
            with (o/'configure.log').open('wb') as log:
                run([src/'configure','--target-list=sh4-softmmu','--without-default-features','--enable-tcg','--enable-pixman','--disable-fdt','--disable-docs','--disable-werror','--disable-install-blobs','--extra-ldflags=-Wl,-rpath-link,'+env['LD_LIBRARY_PATH']],cwd=build,env=env,stdout=log,stderr=subprocess.STDOUT)
        st=time.monotonic();lf=o/(bits+'.log')
        with lf.open('wb') as log:run(['ninja','-j6','qemu-system-sh4'],env=env,cwd=build,stdout=log,stderr=subprocess.STDOUT)
        dur=round(time.monotonic()-st,2);q=build/'qemu-system-sh4'
        with tempfile.TemporaryDirectory() as td:
            td=Path(td);fx=irq.write_fixtures(w/'sysroot/usr/bin',td,env)
            irqs={}
            for nam,(fl,_,_) in fx.items():
                row=irq.run_guest(q,src/'pc-bios',mon,td/('test-'+nam),fl,env)['guest']
                irqs[nam]={'irq':row['count'],'intevt':row['intevt']}
            if irqs['late_unmask']!={'irq':int(bits[0]),'intevt':0x400*int(bits[0])} or irqs['armed_overflow']['irq']!=1 or irqs['never_started']['irq']!=0: raise ValueError('timer behavior mismatch')
            hits={}
            for direct in ([False,True] if bits[1]=='1' else [False]):
                d=td/('attr-'+str(direct));d.mkdir();flash,_=mm.fixture(w,direct,d)
                obs=mm.single(q,src/'pc-bios',flash,mon,d,direct,bits[2]=='1')
                hits[str(direct)]={k:obs[k] for k in ('captured_UTLB_hits','direct_ITLB_hits','later_PTEA_read')}
        runs[bits]=dict(binary_sha256=sha(q),build_log_sha256=sha(lf),build_s=dur,timer=irqs,attributes=hits)
        prior=bits
    return dict(schema='omega025.qemu.factorial.v1',bit_order=['TMU','PTEA-read','TC-SA-array-read'],first_clean_build='111',other_builds='incremental clean-source changes; same build directory; distinct final binaries',execution_order=states,runs=runs,wall_seconds=round(time.monotonic()-started,2),source_sha256=sha(t),patches={f.name:sha(f) for f in files},ptea_absent='no unsupported PTEA read was attempted when the readback patch was absent',oem_runs=0)
if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    for k in ('base','work','r19','output'):ap.add_argument(k,type=lambda x:Path(x).resolve(strict=True))
    print(json.dumps(main(ap.parse_args()),indent=2,sort_keys=True))
