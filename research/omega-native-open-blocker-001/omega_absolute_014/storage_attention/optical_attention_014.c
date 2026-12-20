/* SPDX-License-Identifier: MIT
 * Authored second optical control: complete ordinary CD exchange while
 * polling is suspended, then real media-change sense drives invalidation.
 */
#define reader_main immutable_013_entry_unused
#include "guest_optical_013.c"
#undef reader_main
#include "media_epoch_014.h"

enum { MAGIC_A=0x414f3431u, START_A=1, READY_TO_SWAP_A=30, DONE_A=100 };
typedef struct {
 u32 magic,phase,failure,done;
 u32 capacity,pre_lba,post_lba,pre_size,post_size;
 u32 media_generation_before,media_generation_after;
 u32 first_sense, second_sense, stale_status, old_could_pass_without_consuming_attention;
 u32 offsets_checked,no_read_late,guard_unchanged;
 u32 pre_sectors,post_sectors;
} LogA;
_Static_assert(sizeof(LogA)==80,"attention control wire size");
#define OUT_A ((volatile LogA *)0xac020000u)
#define DATA_A ((byte *)0xac024000u)
#define WINDOW_A 61u
#define POSITION_A 4085u

static int capacity_a(void) {
 byte cmd[12],data[8];
 u32 phases,last;
 zero(cmd,12);cmd[0]=0x25;
 if (!packet(cmd,data,8,SECTOR,&phases) || be(data+4,4)!=SECTOR) return 0;
 last=be(data,4);
 if (last<31 || last>=0x100000) return 0;
 OUT_A->capacity=RES->volume=last+1;
 return 1;
}
static int volume_cursor_a(MediaEpoch *epoch,Cursor *cursor,MediaTicket *ticket,int joliet) {
 Extent root[2],db;
 RES->pvd=RES->svd=RES->terminator=0;
 if (!capacity_a() || !block_read(16,BUF,DISCOVERY,SECTOR) || !descriptors(&root[0],&root[1])
     || lookup(&root[joliet],"DB",joliet,&db,DISCOVERY)!=1 || !db.dir
     || !file_open(&db,MP0,joliet,cursor,DISCOVERY)
     || !media_attach(epoch)) return 0;
 return media_issue(epoch,ticket)==MEDIA_OK;
}
static enum MediaStatus checked_read_a(const MediaEpoch *epoch,const MediaTicket *ticket,
                                       Cursor *cursor,byte *data,u32 len,u32 *got) {
 enum MediaStatus status=media_check(epoch,ticket);
 if (status!=MEDIA_OK) return status;
 return file_read(cursor,data,len,got,SECTOR,0)?MEDIA_OK:MEDIA_IO;
}
static int wait_change_a(MediaEpoch *epoch,const MediaTicket *ticket) {
 byte cmd[12], unused[1];
 u32 key, i, phases;
 zero(cmd,12); /* TEST UNIT READY; never signals readiness to the device. */
 for (i=0;i<4194304;i++) {
  if (packet(cmd,unused,0,SECTOR,&phases)) {
   if (OUT_A->second_sense==0x062800u) return 1;
  } else {
   if (!(RES->last_status&1) || !sense(&key) || (key!=0x023a00 && key!=0x062800)) return 0;
   if (key==0x023a00 && !OUT_A->first_sense) OUT_A->first_sense=key;
   if (key==0x062800 && !OUT_A->second_sense) {
    OUT_A->second_sense=key;
    /* This is an admission-only query, no read. It detects precisely the
     * stale eligibility that ignoring the real event would leave behind. */
    OUT_A->old_could_pass_without_consuming_attention=(media_check(epoch,ticket)==MEDIA_OK);
    media_detach(epoch);
   }
  }
  for (volatile u32 delay=0;delay<4096;delay++) {}
 }
 return 0;
}
static int blind_a(void) {
 MediaEpoch e;
 MediaTicket old,new;
 Cursor pre,post;
 u32 n,before,track,i;
 byte guard[16];
 e.generation=e.attached=0;
 if (!volume_cursor_a(&e,&pre,&old,0) || !file_seek(&pre,POSITION_A)
     || checked_read_a(&e,&old,&pre,DATA_A,WINDOW_A,&n)!=MEDIA_OK || n!=WINDOW_A) return 2;
 OUT_A->pre_lba=pre.file.lba;OUT_A->pre_size=pre.file.size;
 OUT_A->media_generation_before=e.generation;OUT_A->pre_sectors=RES->ntrace;
 OUT_A->phase=READY_TO_SWAP_A;
 if (!wait_change_a(&e,&old) || !volume_cursor_a(&e,&post,&new,1)) return 3;

 OUT_A->media_generation_after=e.generation;
 OUT_A->post_lba=post.file.lba;OUT_A->post_size=post.file.size;
 before=RES->ntrace;track=pre.pos; n=0x11223344u;
 for (i=0;i<sizeof(guard);i++) guard[i]=0x35;
 OUT_A->stale_status=(u32)checked_read_a(&e,&old,&pre,guard,sizeof(guard),&n);
 if (OUT_A->stale_status!=MEDIA_STALE || n!=0x11223344u
     || before!=RES->ntrace || pre.pos!=track) return 4;
 OUT_A->no_read_late=1;
 for (i=0;i<sizeof(guard);i++) if (guard[i]!=0x35) return 5;
 OUT_A->guard_unchanged=1;
 if (!file_seek(&post,POSITION_A) ||
     checked_read_a(&e,&new,&post,DATA_A+128,WINDOW_A,&n)!=MEDIA_OK || n!=WINDOW_A
     || !bytes_eq(DATA_A,DATA_A+128,WINDOW_A)) return 6;
 OUT_A->offsets_checked=2;OUT_A->post_sectors=RES->ntrace;
 return 0;
}
void reader_main(void) {
 volatile u32 *p=(volatile u32 *)OUT_A;
 u32 i;
 for (i=0;i<sizeof(LogA)/sizeof(u32);i++) p[i]=0;
 p=(volatile u32 *)RES;
 for (i=0;i<sizeof(Result)/sizeof(u32);i++) p[i]=0;
 OUT_A->magic=MAGIC_A;OUT_A->phase=START_A;
 CTL=2; IDE[12]=0xa0;
 OUT_A->failure=(ready_status()>=0 && ((u32)IDE[10]<<8|IDE[8])==0xeb14u) ? (u32)blind_a() : 1u;
 if (OUT_A->failure==0) OUT_A->phase=DONE_A;
 OUT_A->done=DONE;
}
