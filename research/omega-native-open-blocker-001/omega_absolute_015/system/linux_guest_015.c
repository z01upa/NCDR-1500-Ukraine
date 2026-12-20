/* Authored fixture. Stock Linux userspace ABI, no OEM code or raw device access. */
typedef unsigned int u32;
typedef unsigned char byte;
typedef long word;
#define N 6663
#define RESERVE 7060
#define GUARD 0xa6

/* Linux SH system call table and ordinary TRAPA userspace calling convention.
 * No exception handler, privileged register, or emulator-supplied return values. */
#define SYSCALL(code) \
    register word r3 __asm__("r3") = n; \
    register word r0 __asm__("r0"); \
    __asm__ volatile ("trapa #" #code "\n\t" \
        "or r0,r0\n\tor r0,r0\n\tor r0,r0\n\tor r0,r0\n\tor r0,r0" \
        : "=r"(r0) : ARGS : "memory", "t"); \
    return r0
static inline word s0(word n)
{
#define ARGS "r"(r3)
    SYSCALL(0x10);
#undef ARGS
}
static inline word s1(word n, word a)
{
    register word r4 __asm__("r4") = a;
#define ARGS "r"(r3), "r"(r4)
    SYSCALL(0x11);
#undef ARGS
}
static inline word s3(word n, word a, word b, word c)
{
    register word r4 __asm__("r4") = a;
    register word r5 __asm__("r5") = b;
    register word r6 __asm__("r6") = c;
#define ARGS "r"(r3), "r"(r4), "r"(r5), "r"(r6)
    SYSCALL(0x13);
#undef ARGS
}
enum { EXIT=1, FORK=2, READ=3, WRITE=4, OPEN=5, CLOSE=6, WAITPID=7,
       LSEEK=19, GETPID=20, PAUSE=29, DUP=41, UNAME=122 };
enum { SEEK_SET=0, SEEK_CUR=1 };
static volatile byte fork_private;
static byte pool[4096+RESERVE] __attribute__((aligned(4096)));
static char line[2*RESERVE+32];
static const char path[]="/fixture.bin";
static char *put(char *a, const char *b) { while (*b) *a++=*b++; return a; }
static char *hex32(char *a, u32 x) {
    const char *digit="0123456789abcdef";
    for (unsigned i=0; i<8; ++i) { *a++=digit[x>>28]; x <<= 4; }
    return a;
}
static int send(const char *p, word n) {
    while (n) {
        word x=s3(WRITE, 1, (word)p, n);
        if (x<=0 || x>n) return 0;
        n-=x; p+=x;
    }
    return 1;
}
static void item(const char *name, word value) {
    char *p=put(line,"O15:S ");
    p=put(p,name); *p++=' '; p=hex32(p,(u32)value); *p++='\n';
    (void)send(line,p-line);
}
static int send_uname(void) {
    /* Linux new_utsname fields: sysname, nodename, release, version, machine,
     * domainname. No writable global system state is tested. */
    char name[6][65];
    if (s1(UNAME,(word)&name)!=0) return 0;
    if (name[0][0]!='L' || name[0][1]!='i' || name[0][2]!='n' ||
        name[0][3]!='u' || name[0][4]!='x' || name[0][5]!=0 ||
        name[2][64]!=0 || name[4][64]!=0) return 0;
    char *p=put(line,"O15:K Linux ");
    p=put(p,name[2]); *p++=' '; p=put(p,name[4]); *p++='\n';
    return send(line,p-line);
}
static int die(const char *why) {
    char *p=put(line,"O15:FAIL "); p=put(p,why); *p++='\n';
    (void)send(line,p-line); return 8;
}
#define MUST(ok,why) do { if (!(ok)) return die(why); } while (0)
static word cur(word fd) { return s3(LSEEK,fd,0,SEEK_CUR); }
static word seek(word fd, word off) { return s3(LSEEK,fd,off,SEEK_SET); }
static word open_read(const char *p) { return s3(OPEN,(word)p,0,0); }
static int read_window(const char *id, word fd, word start, word req, word expected,
                       int check_cursor) {
    const char *d="0123456789abcdef";
    /* 20 bytes before the first 4 KiB boundary, then at least 2 more pages. */
    byte *dest=pool+4076;
    unsigned bound=4076+(unsigned)req+16;
    if (req<1 || req>7000 || bound>sizeof(pool)) return 0;
    if (check_cursor && cur(fd)!=start) return 0;
    for (unsigned i=4060;i<bound;++i) pool[i]=GUARD;
    word got=s3(READ,fd,(word)dest,req);
    if (got!=expected || got>req) return 0;
    if (check_cursor && cur(fd)!=start+got) return 0;
    unsigned size=(got<0)?0:(unsigned)got;
    for (unsigned i=4060;i<4076;++i) if(pool[i]!=GUARD) return 0;
    for (unsigned i=4076+size;i<bound;++i) if(pool[i]!=GUARD) return 0;
    char *p=put(line,"O15:W "); p=put(p,id); *p++=' ';
    p=hex32(p,(u32)start); *p++=' '; p=hex32(p,(u32)got); *p++=' ';
    for (unsigned i=0;i<size;++i) { *p++=d[dest[i]>>4]; *p++=d[dest[i]&15]; }
    *p++='\n';
    return send(line,p-line);
}
static int child(word a, word b, word parent) {
    MUST(s0(GETPID)>1 && s0(GETPID)!=parent, "child_pid");
    MUST(cur(a)==81 && cur(b)==64,"child_initial_offsets");
    MUST(fork_private==0x23,"child_initial_private_byte");
    fork_private=0x6d;
    item("child_private_byte",fork_private);
    MUST(seek(a,4090)==4090,"child_seek");
    MUST(read_window("child_boundary",a,4090,24,24,1),"child_boundary");
    return 0;
}
static int experiment(void) {
    word a,b,c,d,pid,got,st=-1;
    MUST(s0(GETPID)==1,"linux_init_pid");
    MUST(send_uname(),"uname");
    item("linux_init",1);
    a=open_read(path);
    MUST(a>=3 && a<64,"open");
    MUST(read_window("first64",a,0,64,64,1),"first64");
    b=s1(DUP,a);
    MUST(b>=3 && b<64 && b!=a,"dup");
    MUST(read_window("dup_shared",b,64,17,17,1) && cur(a)==81,"dup_position");
    c=open_read(path);
    MUST(c>=3 && c<64 && c!=a && c!=b,"second_open");
    MUST(read_window("independent64",c,0,64,64,1) && cur(a)==81 && cur(b)==81,
         "open_position");
    fork_private=0x23;
    pid=s0(FORK);
    if (pid==0) {
        word child_status=child(a,c,1);
        (void)s1(EXIT,child_status);
        for(;;) (void)s0(PAUSE);
    }
    MUST(pid>1,"fork");
    got=s3(WAITPID,pid,(word)&st,0);
    MUST(got==pid && st==0 && cur(a)==4114 && cur(b)==4114 && cur(c)==64,
         "parent_wait_shared_position");
    item("parent_observed_fork_position",cur(b));
    MUST(fork_private==0x23,"parent_private_byte");
    item("parent_private_byte",fork_private);
    MUST(s1(CLOSE,c)==0 && read_window("closed_before_reopen",c,0,64,-9,0),"closed_fd");
    MUST(s1(CLOSE,a)==0 && cur(b)==4114,"dup_survives_close");
    MUST(seek(b,0)==0 && read_window("full",b,0,7000,N,1),"full");
    MUST(read_window("full_eof",b,N,81,0,1),"full_eof");
    got=open_read("/fixture.absent");
    MUST(got==-2,"missing_file"); item("missing_file",got);
    MUST(s1(CLOSE,b)==0,"close_dup");
    d=open_read(path);
    MUST(d>=3 && d<64,"reopen");
    MUST(read_window("reopen64",d,0,64,64,1),"reopen64");
    MUST(seek(d,N-11)==N-11 && read_window("short_tail",d,N-11,32,11,1),"short_tail");
    MUST(read_window("tail_eof",d,N,32,0,1),"tail_eof");
    MUST(s1(CLOSE,d)==0 && read_window("closed_after_reopen",d,0,77,-9,0),"closed_after");
    item("all_observations_complete",1);
    return 0;
}
void guest_main(void) {
    (void)experiment();
    for(;;) (void)s0(PAUSE); /* Host ends the private VM after observing completion. */
}
