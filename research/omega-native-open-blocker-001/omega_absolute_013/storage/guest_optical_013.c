/* SPDX-License-Identifier: MIT
 * OMEGA 013. Standalone authored SH-4 R2D+ read-only CD client.
 * No Siemens, Windows CE, input media data, or fixed file/extent LBAs linked.
 * A bounded, single-extent, non-interleaved ECMA-119/Joliet subset only.
 */
typedef unsigned char byte;
typedef unsigned short word;
typedef unsigned int u32;
typedef struct { u32 lba, size, dir; } Extent;
typedef struct { u32 which, pos, open; Extent file; } Cursor;
enum { SECTOR=2048, NFILE=4, NWINDOW=10, NTRACE=128, RAW_N=16, POOL_N=16384 };
enum { ZONE, MP0, PDX, FEA, DISCOVERY=32, REOPEN=33 };
enum { MAGIC=0x31334f47u, DONE=0x21444e45u, EMPTY_WAIT=42, FINISH=100 };
enum {
 RESET_SIGNATURE=1, DEVICE_READY=2, CAPACITY=3, DESCRIPTORS=4, DIRECTORIES=5,
 REOPEN_Z=6, MP0_READ=7, PDX_READ=8, FEA_READ=9, GUEST_INCOMPATIBLE=10
};
typedef struct { u32 lba, size, secondary_lba, secondary_size; } File;
typedef struct { u32 which, offset, wanted, took, output; } Window;
typedef struct { u32 lba, role, phase_count; } Trace;
typedef struct {
 u32 magic, phase, failed, done, volume, ntrace, data_phases, signature;
 u32 empty_status, empty_sense, after_insert, last_status;
 u32 pvd, svd, terminator, sector_limit, nwindow, cursor_controls;
 u32 seek_zero_reads, negative_path, wrong_namespace, reopen_equal;
 u32 fea_at, fea_logical, fea_rows, fea_stored, raw_lba, raw_blocks;
 u32 last_packet_stage, file_lookup_count, directory_sectors, pad;
 u32 roots_and_db[2][4];
 File files[NFILE];
 Window windows[NWINDOW];
 Trace trace[NTRACE];
} Result;
#define RES ((volatile Result *)0xac008000u)
#define BUF ((byte *)0xac006000u)
#define POOL ((byte *)0xac010000u)
#define RAW ((byte *)0xac018000u)
#define IDE ((volatile byte *)0xb4001000u)
#define CTL (*(volatile byte *)0xb400080cu)
#define DAT (*(volatile word *)0xb4001000u)

static void zero(byte *p,u32 n) { while (n--) *p++=0; }
static int bytes_eq(const byte *a,const byte *b,u32 n) {
 while (n--) if (*a++ != *b++) return 0;
 return 1;
}
static void bytes_copy(byte *a,const byte *b,u32 n) {
 while (n--) *a++=*b++;
}
static u32 le(const byte *p,u32 n) {
 u32 v=0, i=0;
 for (;i<n;i++) v|=(u32)p[i]<<(8*i);
 return v;
}
static u32 be(const byte *p,u32 n) {
 u32 v=0;
 while (n--) v=(v<<8)|*p++;
 return v;
}
static int mirror(const byte *p,u32 n,u32 *answer) {
 u32 a=le(p,n);
 if (be(p+n,n)!=a) return 0;
 *answer=a;
 return 1;
}
static int ready_status(void) {
 u32 i=1048576;
 while (i--) {
  unsigned s=IDE[14];
  if (!(s&128)) { RES->last_status=s; return (int)s; }
 }
 return -1;
}
/* Inbound PIO only, even byte transfers (the bounded observed commands). */
static int packet(const byte cmd[12],byte *dest,u32 want,u32 limit,u32 *phases) {
 u32 used=0, i, num;
 int s;
 RES->last_packet_stage=1;
 *phases=0;
 s=ready_status();
 if (s<0 || (s&8)!=0 || limit==0 || limit>SECTOR) return 0;
 IDE[2]=0; IDE[8]=(byte)limit; IDE[10]=(byte)(limit>>8); IDE[14]=0xa0;
 RES->last_packet_stage=2;
 s=ready_status();
 if (s<0 || (s&0x89)!=8 || (IDE[4]&3)!=1) return 0;
 for (i=0;i<12;i+=2) DAT=(word)(cmd[i]|((word)cmd[i+1]<<8));
 RES->last_packet_stage=3;
 for (;;) {
  s=ready_status();
  if (s<0 || (s&1)) return 0;
  if (!(s&8)) {
   RES->last_packet_stage=4;
   return (s&0x80)==0 && (IDE[4]&3)==3 && used==want;
  }
  if ((IDE[4]&3)!=2) return 0;
  num=((u32)IDE[10]<<8)|IDE[8];
  if (!num || (num&1) || num>want-used || num>limit || *phases>=16) return 0;
  (*phases)++;
  for (i=0;i<num;i+=2) {
   word w=DAT;
   dest[used+i]=(byte)w;
   dest[used+i+1]=(byte)(w>>8);
  }
  used+=num;
 }
}
static int block_read(u32 lba,byte *dest,u32 role,u32 limit) {
 byte cmd[12];
 u32 phases,k=RES->ntrace;
 if (k>=NTRACE || (RES->volume&&lba>=RES->volume)) return 0;
 zero(cmd,12);
 cmd[0]=0x28;
 cmd[2]=(byte)(lba>>24); cmd[3]=(byte)(lba>>16);
 cmd[4]=(byte)(lba>>8); cmd[5]=(byte)lba; cmd[8]=1;
 if (!packet(cmd,dest,SECTOR,limit,&phases)) return 0;
 RES->trace[k].lba=lba; RES->trace[k].role=role;
 RES->trace[k].phase_count=phases; RES->data_phases+=phases; RES->ntrace=k+1;
 return 1;
}
static int sense(u32 *key) {
 byte cmd[12], b[18]; u32 phases;
 zero(cmd,12); cmd[0]=3; cmd[4]=18;
 if (!packet(cmd,b,18,SECTOR,&phases) || (b[0]&127)!=0x70) return 0;
 *key=((u32)(b[2]&15)<<16)|((u32)b[12]<<8)|b[13];
 return 1;
}
static int device(void) {
 byte cmd[12], b[8]; u32 phases, i, s, seen=0, cap;
 if (!block_read(16,BUF,DISCOVERY,SECTOR)) {
  RES->empty_status=RES->last_status;
  if (!(RES->empty_status&1) || !sense(&s) || s!=0x023a00) return 0;
  RES->empty_sense=s; RES->phase=EMPTY_WAIT;
  zero(cmd,12);                    /* TEST UNIT READY */
  for (i=0;i<4194304;i++) {
   if (packet(cmd,b,0,SECTOR,&phases)) { seen=1; break; }
   if (!sense(&s)) return 0;
   if (s!=0x023a00 && s!=0x062800) return 0;
   /* Keep this a real device readiness observation, not a host wakeup.
    * Polling count is deliberately NOT a deterministic result. */
   for (volatile u32 delay=0; delay<4096; delay++) {}
  }
  if (!seen) return 0;
  RES->after_insert=1;
  if (!block_read(16,BUF,DISCOVERY,SECTOR)) return 0;
 }
 RES->phase=DEVICE_READY;
 zero(cmd,12); cmd[0]=0x25;
 if (!packet(cmd,b,8,SECTOR,&phases)) return 0;
 cap=be(b,4);
 if (cap<31 || cap>=0x100000 || be(b+4,4)!=SECTOR) return 0;
 RES->sector_limit=SECTOR; RES->volume=cap+1; RES->phase=CAPACITY;
 return 1;
}

static int entry(const byte *p,u32 n,Extent *out) {
 u32 l,s,vol;
 if (n<34 || p[0]!=n || !p[32] || (u32)p[32]+33>n
     || p[1] || p[26] || p[27] || (p[25]&128)
     || !mirror(p+28,2,&vol) || vol!=1
     || !mirror(p+2,4,&l) || !mirror(p+10,4,&s)
     || l<16 || l>=RES->volume
     || (s && ((s-1)>>11)+1>RES->volume-l)) return 0;
 out->lba=l;out->size=s;out->dir=(p[25]&2)!=0;
 return 1;
}
static int descriptor_at(u32 lba,int type,Extent *root) {
 u32 sectors,bs,n;
 if (BUF[0]!=type || BUF[6]!=1 || !bytes_eq(BUF+1,(const byte *)"CD001",5)
     || !mirror(BUF+80,4,&sectors) || sectors!=RES->volume 
     || !mirror(BUF+128,2,&bs) || bs!=SECTOR) return 0;
 if (type==2 && !bytes_eq(BUF+88,(const byte *)"%/E",3)) return 0;
 n=BUF[156];
 if (n<34 || BUF[188]!=1 || BUF[189]!=0 || !entry(BUF+156,n,root) || !root->dir
     || !root->size || root->size>12*SECTOR) return 0;
 if (type==1) RES->pvd=lba; else RES->svd=lba;
 return 1;
}
static int descriptors(Extent *a,Extent *b) {
 /* device() already read actual sector 16 into BUF; READ CAPACITY writes a separate array. */
 u32 i;
 if (!descriptor_at(16,1,a)) return 0;
 for (i=17; i<24; i++) {
  if (!block_read(i,BUF,DISCOVERY,SECTOR) || BUF[6]!=1
      || !bytes_eq(BUF+1,(const byte *)"CD001",5)) return 0;
  if (BUF[0]==2 && !RES->svd && !descriptor_at(i,2,b)) return 0;
  if (BUF[0]==255) { RES->terminator=i; break; }
 }
 return RES->pvd && RES->svd && RES->terminator;
}
static int ident(const byte *b,u32 n,const char *name,int joliet) {
 u32 i=0, k=0, unit=joliet?2:1;
 if (!n || (joliet && (n & 1))) return 0;
 if (n==1 && (b[0]==0 || b[0]==1)) return 0;
 while (name[i] && k+unit<=n) {
  if (joliet && b[k]) return 0;
  if (b[k+unit-1]!=(byte)name[i]) return 0;
  k+=unit; i++;
 }
 if (name[i]) return 0;
 if (k==n) return 1;
 /* The pinned single-version directory scope. Directories have no suffix. */
 return k+2*unit==n && (!joliet || (!b[k] && !b[k+unit])) &&
        b[k+unit-1]==';' && b[k+2*unit-1]=='1';
}
static const char *name_for(u32 i) {
 switch(i) {
 case ZONE:return "ZONE.CFG";
 case MP0:return "BNLZ.MP0";
 case PDX:return "BNLZ.PDX";
 default:return "BNLZ.FEA";
 }
}
static int lookup(const Extent *dir,const char *name,int joliet,Extent *e,u32 role) {
 u32 remain=dir->size,lba=dir->lba,lim,p,n;
 int found=0;
 Extent cur;
 if (!dir->dir || !remain || remain>12*SECTOR) return -1;
 RES->file_lookup_count++;
 while (remain) {
  lim=remain>SECTOR?SECTOR:remain;
  if (!block_read(lba++,BUF,role,SECTOR)) return -1;
  RES->directory_sectors++;
  for (p=0;p<lim;p+=n) {
   n=BUF[p];
   if (!n) {
    for (;p<lim;p++) if (BUF[p]) return -1;
    break;
   }
   if (n>lim-p || !entry(BUF+p,n,&cur)) return -1;
   if (!ident(BUF+p+33,BUF[p+32],name,joliet)) continue;
   if (found++) return -1;
   e->lba=cur.lba;e->size=cur.size;e->dir=cur.dir;
  }
  remain-=lim;
 }
 return found;
}
static int file_open(const Extent *dir,u32 which,int joliet,Cursor *c,u32 role) {
 if (!c || lookup(dir,name_for(which),joliet,&c->file,role)!=1 || c->file.dir || !c->file.size) return 0;
 c->which=which; c->pos=0; c->open=1;
 return 1;
}
static int file_seek(Cursor *c,u32 pos) {
 if (!c->open || pos>c->file.size) return 0;
 c->pos=pos;
 return 1;
}
static int file_read(Cursor *c,byte *out,u32 wanted,u32 *done,u32 limit,int preserve_raw) {
 u32 byte_at=c->pos, took, left, lba, local, run, ofs=0;
 if (!c->open || byte_at>c->file.size || wanted>8192) return 0;
 took=c->file.size-byte_at; if (took>wanted) took=wanted;
 left=took;
 if (preserve_raw) {
  RES->raw_lba=c->file.lba+(byte_at>>11); RES->raw_blocks=0;
 }
 while (left) {
  byte *s=BUF;
  lba=c->file.lba+(byte_at>>11);
  if (preserve_raw) {
   if (RES->raw_blocks>=RAW_N) return 0;
   s=RAW+SECTOR*RES->raw_blocks;
  }
  if (!block_read(lba,s,c->which,limit)) return 0;
  if (preserve_raw) RES->raw_blocks++;
  local=byte_at&(SECTOR-1);run=SECTOR-local;if (run>left) run=left;
  bytes_copy(out+ofs,s+local,run);
  ofs+=run; byte_at+=run;left-=run;
 }
 /* CDFS reference numerical window is inclusive of the ending sector
  * exactly at a boundary. Preserve that sector only when within extent.
  * It is a separate actual optical read, never derived from host bytes. */
 if (preserve_raw && took && !(byte_at&(SECTOR-1)) && byte_at<c->file.size) {
  if (RES->raw_blocks>=RAW_N ||
      !block_read(c->file.lba+(byte_at>>11),RAW+SECTOR*RES->raw_blocks,c->which,limit)) return 0;
  RES->raw_blocks++;
 }
 c->pos=byte_at;
 *done=took;
 return 1;
}
static int window(Cursor *c,u32 pos,u32 wanted,u32 output,u32 expect,u32 limit,int preserve_raw) {
 u32 n,k=RES->nwindow;
 if (k>=NWINDOW || output>POOL_N || wanted>POOL_N-output || !file_seek(c,pos)
     || !file_read(c,POOL+output,wanted,&n,limit,preserve_raw) || n!=expect) return 0;
 RES->windows[k].which=c->which; RES->windows[k].offset=pos;
 RES->windows[k].wanted=wanted; RES->windows[k].took=n;RES->windows[k].output=output;
 RES->nwindow=k+1;
 return 1;
}
static int feature(Cursor *c) {
 /* Ordinary read-only format scope, only known FEA mode and L1 catalogue
  * ordinal. No fixed media sector, catalogue byte offset, or stored body. */
 const u32 cell=53586, level=1;
 u32 catalog, nx, ny, end, logical, start,count,body;
 byte *header=POOL+1024,*row=POOL+1536;
 if (!window(c,0,404,1024,404,SECTOR,0) ||
     !bytes_eq(header,(const byte *)"(*$SIEMENS&^)",13) ||
     !bytes_eq(header+64,(const byte *)"08",2) || be(header+88,4)!=4) return 0;
 header+=100+76*level;
 nx=be(header+24,4);ny=be(header+28,4);catalog=be(header+72,4);
 if (!nx || nx>1024 || !ny || ny>1024 || cell+1>=nx*ny || catalog<404 || catalog>=c->file.size
     || 10*(nx*ny+1)>c->file.size-catalog) return 0;
 if (!window(c,catalog+cell*10,14,1536,14,SECTOR,0)) return 0;
 start=be(row,4); logical=be(row+4,4); count=be(row+8,2); end=be(row+10,4);
 body=catalog+10*(nx*ny+1);
 if (start<body || start>=end || end>c->file.size || end-start<6 || end-start>8192
     || logical<end-start || logical>32768 || !count || count>2048) return 0;
 RES->fea_at=start;RES->fea_logical=logical;RES->fea_rows=count;RES->fea_stored=end-start;
 return window(c,start,end-start,4096,end-start,512,1);
}
static int body(void) {
 Extent root[2], db[2], tmp;
 Cursor c[4], mirror_c, again;
 u32 t,i,old,got;
 if (!device()) return DEVICE_READY;
 if (!descriptors(&root[0],&root[1])) return DESCRIPTORS;
 RES->phase=DESCRIPTORS;
 for (t=0;t<2;t++) {
  if (lookup(&root[t],"DB",(int)t,&db[t],DISCOVERY)!=1 || !db[t].dir) return DIRECTORIES;
  RES->roots_and_db[t][0]=root[t].lba;RES->roots_and_db[t][1]=root[t].size;
  RES->roots_and_db[t][2]=db[t].lba;RES->roots_and_db[t][3]=db[t].size;
 }
 if (root[0].lba==root[1].lba || db[0].lba==db[1].lba) return DIRECTORIES;
 for (i=0;i<NFILE;i++) {
  if (!file_open(&db[0],i,0,&c[i],DISCOVERY) ||
      !file_open(&db[1],i,1,&mirror_c,DISCOVERY) ||
      c[i].file.lba!=mirror_c.file.lba || c[i].file.size!=mirror_c.file.size) return DIRECTORIES;
  RES->files[i].lba=c[i].file.lba;RES->files[i].size=c[i].file.size;
  RES->files[i].secondary_lba=mirror_c.file.lba;RES->files[i].secondary_size=mirror_c.file.size;
 }
 if (lookup(&db[0],"NO013.DAT",0,&tmp,DISCOVERY)!=0 ||
     lookup(&db[1],"NO013.DAT",1,&tmp,DISCOVERY)!=0) return DIRECTORIES;
 RES->negative_path=2;
 RES->phase=DIRECTORIES;
 if (c[ZONE].file.size!=78 || !window(&c[ZONE],0,192,0,78,SECTOR,0)) return REOPEN_Z;
 old=RES->ntrace;
 if (c[ZONE].pos!=78 || !file_read(&c[ZONE],POOL+200,17,&got,SECTOR,0) || got ||
     file_seek(&c[ZONE],79) || c[ZONE].pos!=78 || RES->ntrace!=old) return REOPEN_Z;
 RES->cursor_controls|=1;
 c[ZONE].open=0;                 /* no CE handle; explicit authored cursor invalidation */
 if (file_read(&c[ZONE],POOL+200,1,&got,SECTOR,0) || RES->ntrace!=old) return REOPEN_Z;
 RES->cursor_controls|=2;
 RES->seek_zero_reads=1;
 if (!file_open(&db[1],ZONE,1,&again,REOPEN) || again.pos ||
     again.file.lba!=c[ZONE].file.lba || again.file.size!=c[ZONE].file.size ||
     !window(&again,0,192,256,78,SECTOR,0) || !bytes_eq(POOL,POOL+256,78)) return REOPEN_Z;
 RES->reopen_equal=1;
 RES->phase=REOPEN_Z;
 if (c[MP0].file.size<32768
     || !window(&c[MP0],0,96,512,96,SECTOR,0)
     || !window(&c[MP0],2047,23,640,23,512,0)
     || !window(&c[MP0],c[MP0].file.size-13,29,704,13,SECTOR,0)) return MP0_READ;
 RES->phase=MP0_READ;
 if (c[PDX].file.size<8192 || !window(&c[PDX],0,188,768,188,SECTOR,0) ||
     !window(&c[PDX],4093,29,992,29,SECTOR,0)) return PDX_READ;
 RES->phase=PDX_READ;
 if (!feature(&c[FEA])) return FEA_READ;
 RES->phase=FINISH;
 return 0;
}
void reader_main(void) {
 volatile u32 *p=(volatile u32 *)RES;
 u32 i;
 for (i=0;i<sizeof(Result)/4;i++) p[i]=0;
 RES->magic=MAGIC;RES->phase=1;
 CTL=2;                         /* polled guest; no IRQ behavior assumed */
 IDE[12]=0xa0;
 if (ready_status()<0) RES->failed=RESET_SIGNATURE;
 else {
  RES->signature=((u32)IDE[10]<<8)|IDE[8];
  if (RES->signature!=0xeb14) RES->failed=RESET_SIGNATURE;
  else RES->failed=(u32)body();
 }
 RES->done=DONE;
}
