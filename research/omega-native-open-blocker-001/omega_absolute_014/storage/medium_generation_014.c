/* SPDX-License-Identifier: MIT
 * Authored R2D+ optical lifecycle diagnostic. Reuses the immutable OMEGA 013
 * ATAPI/ECMA-119 subset; does not boot or call Siemens software.
 */
#define reader_main immutable_013_entry_unused
#include "guest_optical_013.c"
#undef reader_main
#include "media_epoch_014.h"

enum {
    COLD14=1, BEFORE_EJECT=10, BEFORE_INSERT=20, FINISH14=100,
    MAGIC14=0x3431474fu, OBS_SIZE14=128, SNAP_SIZE14=16384,
    PREFIX14=128, CROSS14=61, CROSS_OFFSET14=4085,
    FEABODY14=1024, FEA_LEVEL14=1, FEA_CELL14=53586,
};
typedef struct { MediaEpoch epoch; Extent db[2]; } Volume14;
typedef struct { MediaTicket ticket; Cursor cursor; } Handle14;
typedef struct {
    u32 profile, page01_medium_type, page2a_medium_type, sense;
} Optical14;
typedef struct {
    u32 generation, volume, read10_start, read10_after;
    u32 db[2][2];
    File files[NFILE];
    u32 fea_offset, fea_stored, fea_logical, fea_rows;
} Snapshot14;
typedef struct {
    u32 magic, phase, failed, done;
    u32 reset_signature, not_ready, absent_read_sense, vendor_page_sense;
    u32 open_empty, read_empty, seek_empty, stale_read;
    u32 stale_seek, closed_read, guards_ok, no_cursor_read_negative;
    Optical14 optical[3];
    Snapshot14 snapshots[2];
} Result14;
_Static_assert(sizeof(Result14) == (16+3*4+2*28)*4, "wire layout");
#define LOG14 ((volatile Result14 *)0xac020000u)
#define OBS14 ((byte *)0xac022000u)
#define BYTES14 ((byte *)0xac024000u)

static int configuration14(u32 slot,u32 requested_sense)
{
    byte cmd[12], *dst=OBS14+OBS_SIZE14*slot;
    u32 p;
    zero(cmd,12);
    cmd[0]=0x46; cmd[8]=32;             /* GET CONFIGURATION */
    if (!packet(cmd,dst,20,SECTOR,&p) || be(dst,4)+4!=20 || dst[11]!=8)
        return 0;
    LOG14->optical[slot].profile=be(dst+6,2);
    LOG14->optical[slot].sense=requested_sense;

    cmd[0]=0x5a; cmd[2]=0x01; cmd[8]=16; /* vendor-independent error recovery page */
    if (!packet(cmd,dst+32,16,SECTOR,&p) || be(dst+32,2)+2!=16 || dst[40]!=1)
        return 0;
    LOG14->optical[slot].page01_medium_type=dst[34];

    cmd[2]=0x2a; cmd[8]=30;             /* mechanical status/capabilities page */
    if (!packet(cmd,dst+64,30,SECTOR,&p) || be(dst+64,2)+2!=30 || dst[72]!=0x2a)
        return 0;
    LOG14->optical[slot].page2a_medium_type=dst[66];
    return 1;
}

static int documented_vendor_page_observation14(void)
{
    byte cmd[12], output[16];
    u32 phases, key;
    zero(cmd,12);
    cmd[0]=0x5a; cmd[8]=16;             /* optional vendor-specific page 00 */
    if (packet(cmd,output,16,SECTOR,&phases) || phases || !(RES->last_status&1)
        || !sense(&key) || key!=0x052400)
        return 0;
    LOG14->vendor_page_sense=key;
    return 1;
}

static int wait_tur14(int target_ready,u32 *miss)
{
    byte cmd[12], unused[1];
    u32 i,p,key;
    zero(cmd,12);
    /* Host never writes guest state. Between the phases the same CPU uses
     * only actual device polling and pauses briefly between attempts. */
    for (i=0;i<4194304;i++) {
        if (packet(cmd,unused,0,SECTOR,&p)) {
            if (target_ready) return 1;
        } else {
            if (!(RES->last_status&1) || !sense(&key)
                || (key!=0x023a00 && key!=0x062800))
                return 0;
            if (!target_ready && key==0x023a00) {
                *miss=key;
                return 1;
            }
        }
        for (volatile u32 delay=0;delay<4096;delay++) {}
    }
    return 0;
}

static int mount14(Volume14 *volume, u32 sample)
{
    byte cmd[12], cap[8];
    Extent root[2];
    u32 p,last,i;
    volatile Snapshot14 *o=&LOG14->snapshots[sample];
    if (volume->epoch.attached) return 0;
    o->read10_start=RES->ntrace;
    zero(cmd,12);
    cmd[0]=0x25;
    if (!packet(cmd,cap,8,SECTOR,&p) || be(cap+4,4)!=SECTOR) return 0;
    last=be(cap,4);
    if (last<31 || last>=0x100000) return 0;
    RES->volume=last+1;
    RES->pvd=RES->svd=RES->terminator=0;
    if (!block_read(16,BUF,DISCOVERY,SECTOR) || !descriptors(&root[0],&root[1]))
        return 0;
    for (i=0;i<2;i++) {
        if (lookup(&root[i],"DB",(int)i,&volume->db[i],DISCOVERY)!=1 || !volume->db[i].dir)
            return 0;
        o->db[i][0]=volume->db[i].lba;
        o->db[i][1]=volume->db[i].size;
    }
    if (root[0].lba==root[1].lba || volume->db[0].lba==volume->db[1].lba
        || !media_attach(&volume->epoch))
        return 0;
    o->generation=volume->epoch.generation;
    o->volume=RES->volume;
    return 1;
}

static enum MediaStatus open14(Volume14 *v,unsigned which,unsigned joliet,Handle14 *h)
{
    if (!v->epoch.attached) return MEDIA_EMPTY;
    if (which>=NFILE || joliet>1 || !file_open(&v->db[joliet],which,(int)joliet,&h->cursor,DISCOVERY))
        return MEDIA_IO;
    return media_issue(&v->epoch,&h->ticket);
}

static enum MediaStatus seek14(const Volume14 *v,Handle14 *h,u32 pos)
{
    enum MediaStatus status=media_check(&v->epoch,&h->ticket);
    if (status!=MEDIA_OK) return status;
    return file_seek(&h->cursor,pos)?MEDIA_OK:MEDIA_IO;
}

static enum MediaStatus read14(const Volume14 *v,Handle14 *h,byte *dst,u32 wanted,u32 *got)
{
    enum MediaStatus status=media_check(&v->epoch,&h->ticket);
    if (status!=MEDIA_OK) return status;
    /* No track/volume claims or transfer until the handle is known current. */
    return file_read(&h->cursor,dst,wanted,got,SECTOR,0)?MEDIA_OK:MEDIA_IO;
}

static int exact14(const Volume14 *v,Handle14 *h,u32 ofs,byte *dest,u32 size)
{
    u32 got;
    return seek14(v,h,ofs)==MEDIA_OK && read14(v,h,dest,size,&got)==MEDIA_OK && got==size;
}

static int fea_cell14(Volume14 *v,Handle14 *h,u32 sample,byte *out)
{
    byte header[404], pair[14];
    u32 nx,ny,pos,total,directory,logical,first,last,rows;
    volatile Snapshot14 *o=&LOG14->snapshots[sample];
    if (!exact14(v,h,0,header,sizeof(header)) || be(header+88,4)!=4
        || !bytes_eq(header,(const byte *)"(*$SIEMENS&^)",13))
        return 0;
    const byte *level=header+100+FEA_LEVEL14*76;
    nx=be(level+24,4); ny=be(level+28,4); directory=be(level+72,4);
    if (!nx || nx>1024 || !ny || ny>1024 || directory<sizeof(header)
        || directory>h->cursor.file.size)
        return 0;
    total=nx*ny;
    if (FEA_CELL14+1>=total || (total+1)*10>h->cursor.file.size-directory)
        return 0;
    pos=directory+FEA_CELL14*10;
    if (!exact14(v,h,pos,pair,sizeof(pair))) return 0;
    first=be(pair,4);logical=be(pair+4,4);rows=be(pair+8,2);last=be(pair+10,4);
    if (first<directory+10*(total+1) || last<=first || last>h->cursor.file.size
        || last-first>8192 || logical<last-first || logical>32768 || !rows)
        return 0;
    if (!exact14(v,h,first,out+FEABODY14,last-first)) return 0;
    o->fea_offset=first; o->fea_stored=last-first; o->fea_logical=logical; o->fea_rows=rows;
    return 1;
}

static int observe14(Volume14 *v, u32 sample, Handle14 *hold)
{
    Handle14 a,b;
    byte *out=BYTES14+SNAP_SIZE14*sample;
    volatile Snapshot14 *o=&LOG14->snapshots[sample];
    u32 i;
    for (i=0;i<NFILE;i++) {
        if (open14(v,i,0,&a)!=MEDIA_OK || open14(v,i,1,&b)!=MEDIA_OK
            || a.cursor.file.lba!=b.cursor.file.lba || a.cursor.file.size!=b.cursor.file.size
            || !exact14(v,sample?&b:&a,0,out+PREFIX14*i,
                        a.cursor.file.size<PREFIX14?a.cursor.file.size:PREFIX14))
            return 0;
        o->files[i].lba=a.cursor.file.lba;
        o->files[i].size=a.cursor.file.size;
        o->files[i].secondary_lba=b.cursor.file.lba;
        o->files[i].secondary_size=b.cursor.file.size;
        if (i==MP0) {
            if (!exact14(v,sample?&b:&a,CROSS_OFFSET14,out+NFILE*PREFIX14,CROSS14))
                return 0;
            if (sample==0) {
                /* Copy fields explicitly; freestanding target has no memcpy. */
                hold->ticket.generation=a.ticket.generation;
                hold->ticket.open=a.ticket.open;
                hold->cursor.which=a.cursor.which;
                hold->cursor.pos=a.cursor.pos;
                hold->cursor.open=a.cursor.open;
                hold->cursor.file.lba=a.cursor.file.lba;
                hold->cursor.file.size=a.cursor.file.size;
                hold->cursor.file.dir=a.cursor.file.dir;
            }
        }
        if (i==FEA && !fea_cell14(v,sample?&b:&a,sample,out)) return 0;
        media_close(&a.ticket); media_close(&b.ticket);
    }
    o->read10_after=RES->ntrace;
    return 1;
}

static int lifecycle14(void)
{
    Volume14 volume;
    Handle14 old, unavailable;
    byte check[16], fresh[16];
    u32 not_ready=0, got=0xa1b2c3d4u, i, before, here;

    volume.epoch.generation=volume.epoch.attached=0;
    if (!wait_tur14(1,&not_ready) || !configuration14(0,0)
        || LOG14->optical[0].profile!=8 || !documented_vendor_page_observation14()
        || !mount14(&volume,0) || !observe14(&volume,0,&old))
        return 2;

    LOG14->phase=BEFORE_EJECT;
    if (!wait_tur14(0,&not_ready)) return 3;
    LOG14->not_ready=not_ready;
    media_detach(&volume.epoch);
    /* This uncached READ(10) is the independent device-side empty negative. */
    if (!configuration14(1,not_ready) || LOG14->optical[1].profile
        || block_read(16,BUF,DISCOVERY,SECTOR) || !(RES->last_status&1)
        || !sense(&not_ready) || not_ready!=0x023a00)
        return 4;
    LOG14->absent_read_sense=not_ready;

    for (i=0;i<sizeof(check);i++) check[i]=(byte)(0xa5u^i);
    before=RES->ntrace; here=old.cursor.pos;
    LOG14->open_empty=(u32)open14(&volume,MP0,0,&unavailable);
    LOG14->seek_empty=(u32)seek14(&volume,&old,0);
    LOG14->read_empty=(u32)read14(&volume,&old,check,sizeof(check),&got);
    if (LOG14->open_empty!=MEDIA_EMPTY || LOG14->seek_empty!=MEDIA_EMPTY
        || LOG14->read_empty!=MEDIA_EMPTY || RES->ntrace!=before || got!=0xa1b2c3d4u
        || old.cursor.pos!=here)
        return 5;
    LOG14->no_cursor_read_negative=1u;
    LOG14->phase=BEFORE_INSERT;

    if (!wait_tur14(1,&not_ready) || !configuration14(2,0)
        || LOG14->optical[2].profile!=8 || !mount14(&volume,1))
        return 6;
    /* Same addressable bytes, same physical directory; different cursor
     * generation. Stale reads must fail even though drive is now ready. */
    before=RES->ntrace;
    LOG14->stale_seek=(u32)seek14(&volume,&old,0);
    LOG14->stale_read=(u32)read14(&volume,&old,check,sizeof(check),&got);
    if (LOG14->stale_read!=MEDIA_STALE || LOG14->stale_seek!=MEDIA_STALE
        || RES->ntrace!=before || got!=0xa1b2c3d4u || old.cursor.pos!=here)
        return 7;
    media_close(&old.ticket);
    LOG14->closed_read=(u32)read14(&volume,&old,check,sizeof(check),&got);
    if (LOG14->closed_read!=MEDIA_CLOSED || RES->ntrace!=before || got!=0xa1b2c3d4u)
        return 8;
    LOG14->no_cursor_read_negative|=2u;
    for (i=0;i<sizeof(check);i++) if (check[i]!=(byte)(0xa5u^i)) return 9;
    LOG14->guards_ok=1u;
    if (!observe14(&volume,1,&old) || open14(&volume,MP0,0,&unavailable)!=MEDIA_OK) return 10;
    if (!exact14(&volume,&unavailable,CROSS_OFFSET14,fresh,sizeof(fresh)) ||
        !bytes_eq(fresh,BYTES14+NFILE*PREFIX14,sizeof(fresh))) return 11;
    LOG14->snapshots[1].read10_after=RES->ntrace;
    return 0;
}

void reader_main(void)
{
    volatile u32 *p=(volatile u32 *)LOG14;
    u32 i;
    for (i=0;i<sizeof(Result14)/sizeof(u32);i++) p[i]=0;
    p=(volatile u32 *)RES;
    for (i=0;i<sizeof(Result)/sizeof(u32);i++) p[i]=0;
    LOG14->magic=MAGIC14;
    LOG14->phase=COLD14;
    CTL=2;
    IDE[12]=0xa0;
    if (ready_status()<0) LOG14->failed=1;
    else {
        LOG14->reset_signature=((u32)IDE[10]<<8)|IDE[8];
        LOG14->failed=LOG14->reset_signature==0xeb14u?(u32)lifecycle14():1u;
    }
    if (LOG14->failed==0) LOG14->phase=FINISH14;
    LOG14->done=DONE;
}
