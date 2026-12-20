/* Authored Linux /init fixture; no OEM data, fake handles, or privileged hooks. */
typedef unsigned int u32;
typedef long word;
typedef unsigned char byte;

_Static_assert(sizeof(word) == 4, "SH Linux 32-bit ABI");
enum {
    SYS_READ=3, SYS_WRITE=4, SYS_OPEN=5, SYS_CLOSE=6, SYS_GETPID=20,
    SYS_GETRUSAGE=77, SYS_UNAME=122, SYS_NANOSLEEP=162, SYS_GETTID=224,
    SYS_FUTEX=240, SYS_GETAFFINITY=242,
    FUTEX_WAIT=0, FUTEX_WAKE=1, EAGAIN=11, ETIMEDOUT=110, EINVAL=22,
    ROUND_COUNT=3, STACK_SIZE=16384
};
struct timespec32 { word sec, ns; };
/* Linux struct rusage: two pairs of old timeval, 14 subsequent words.
   ru_nvcsw and ru_nivcsw are the last two fields. */
struct rusage32 { word fields[16]; word voluntary, involuntary; };
_Static_assert(sizeof(struct rusage32) == 72, "rusage32");
struct worker {
    word role, parent_tid, child_tid;
    word seen_tid, seen_pid, seen_child_tid;
    word aff_result, error, preempt_delta;
    word wait_rc[ROUND_COUNT], wake_rc[ROUND_COUNT], blocked[ROUND_COUNT];
    word stack_ok;
};
static struct worker workers[2];
static byte stacks[2][STACK_SIZE] __attribute__((aligned(4096)));
static word start_flag, phase[4], ready[ROUND_COUNT];
static word channels[ROUND_COUNT][2] = {{97, 141}, {98, 142}, {99, 143}};
static int wrong_round;
extern word new_worker(void *, struct worker *, word *, word *);
extern word spin_phase(word *, word);

#define TRAP(num) \
 __asm__ volatile("trapa #" #num "\n\tor r0,r0\n\tor r0,r0\n\tor r0,r0\n\tor r0,r0\n\tor r0,r0" \
                  : "=r"(r0) : ARGS : "memory", "t")
#define BIND register word r3 __asm__("r3") = n; register word r0 __asm__("r0")
#define ARG4 register word r4 __asm__("r4") = a
#define ARG5 register word r5 __asm__("r5") = b
#define ARG6 register word r6 __asm__("r6") = c
#define ARG7 register word r7 __asm__("r7") = d
static inline word call0(word n) {
    BIND;
#define ARGS "r"(r3)
    TRAP(0x10);
#undef ARGS
    return r0;
}
static inline word call1(word n, word a) {
    BIND; ARG4;
#define ARGS "r"(r3), "r"(r4)
    TRAP(0x11);
#undef ARGS
    return r0;
}
static inline word call2(word n, word a, word b) {
    BIND; ARG4; ARG5;
#define ARGS "r"(r3), "r"(r4), "r"(r5)
    TRAP(0x12);
#undef ARGS
    return r0;
}
static inline word call3(word n, word a, word b, word c) {
    BIND; ARG4; ARG5; ARG6;
#define ARGS "r"(r3), "r"(r4), "r"(r5), "r"(r6)
    TRAP(0x13);
#undef ARGS
    return r0;
}
static inline word call4(word n, word a, word b, word c, word d) {
    BIND; ARG4; ARG5; ARG6; ARG7;
#define ARGS "r"(r3), "r"(r4), "r"(r5), "r"(r6), "r"(r7)
    TRAP(0x14);
#undef ARGS
    return r0;
}
static inline word load(word *p) { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }
static inline void store(word *p, word v) { __atomic_store_n(p, v, __ATOMIC_RELEASE); }
static word nap(void) {
    const struct timespec32 delay = {0, 1000000};
    return call2(SYS_NANOSLEEP, (word)&delay, 0);
}
static word futex_wait(word *p, word expected, word ns) {
    const struct timespec32 delay = {0, ns};
    return call4(SYS_FUTEX, (word)p, FUTEX_WAIT, expected, (word)&delay);
}
static word futex_wake(word *p) { return call3(SYS_FUTEX, (word)p, FUTEX_WAKE, 1); }
static int usage(struct rusage32 *r) {
    return call2(SYS_GETRUSAGE, 1, (word)r) == 0;  /* RUSAGE_THREAD */
}
static int affinity(void) {
    word cpus[4] = {0, 0, 0, 0};
    word n = call3(SYS_GETAFFINITY, 0, sizeof cpus, (word)cpus);
    return n >= 4 && n <= (word)sizeof cpus &&
           cpus[0] == 1 && cpus[1] == 0 && cpus[2] == 0 && cpus[3] == 0;
}
static int until(word *p) {
    for (unsigned i=0; i<3000; ++i) {
        if (load(p) == 1) return 1;
        if (nap() != 0) return 0;
    }
    return 0;
}

word thread_main(struct worker *row) {
    unsigned role=(unsigned)row->role;
    struct rusage32 a,b;
    volatile u32 local[3];
    local[0]=0xa773120fu+role; local[1]=0x1abcfe15u^role; local[2]=0x812016ddu-role;
    row->seen_pid=call0(SYS_GETPID);
    row->seen_tid=call0(SYS_GETTID);
    row->seen_child_tid=load(&row->child_tid);
    row->aff_result=affinity();
#define CHECK_WORK(p,n) do { if (!(p)) { row->error=(n); return (n); } } while (0)
    CHECK_WORK(role < 2 && row->seen_tid > 1 && row->seen_pid == 1 &&
               row->seen_child_tid == row->seen_tid && row->aff_result, 10);
    CHECK_WORK(until(&start_flag), 11);
    CHECK_WORK(usage(&a) && spin_phase(phase, role)==1 && usage(&b), 12);
    CHECK_WORK(b.involuntary >= a.involuntary, 13);
    row->preempt_delta=b.involuntary-a.involuntary;
    for (unsigned r=0; r<ROUND_COUNT; ++r) {
        row->wait_rc[r]=row->wake_rc[r]=999;
        if (role == (r&1u)) {
            CHECK_WORK(usage(&a), 20);
            store(&ready[r], 1);
            row->wait_rc[r]=futex_wait(&channels[r][0], 97+(word)r, 450000000);
            CHECK_WORK(usage(&b) && b.voluntary > a.voluntary, 21);
            row->blocked[r]=1;
            CHECK_WORK(row->wait_rc[r]==((word)r==wrong_round ? -ETIMEDOUT : 0), 22);
        } else {
            CHECK_WORK(until(&ready[r]), 23);
            if ((word)r == wrong_round) {
                row->wake_rc[r]=futex_wake(&channels[r][1]);
                CHECK_WORK(row->wake_rc[r] == 0, 24);
            } else {
                for (unsigned i=0; i<3000; ++i) {
                    row->wake_rc[r]=futex_wake(&channels[r][0]);
                    if (row->wake_rc[r] == 1) break;
                    CHECK_WORK(row->wake_rc[r] == 0 && nap()==0, 25);
                }
                CHECK_WORK(row->wake_rc[r] == 1, 26);
            }
        }
    }
    u32 p=(u32)&local[0], low=(u32)&stacks[role][0];
    row->stack_ok=p>=low && p+sizeof local <= low+STACK_SIZE
        && local[0]==0xa773120fu+role && local[1]==(0x1abcfe15u^role)
        && local[2]==0x812016ddu-role;
    CHECK_WORK(row->stack_ok, 31);
    return 0;   /* Assembly issues SYS_exit, not exit_group. */
#undef CHECK_WORK
}

static char *put(char *p, const char *s) { while (*s) *p++=*s++; return p; }
static char *hex(char *p, u32 v) {
    for (unsigned i=0; i<8; ++i) { *p++="0123456789abcdef"[v>>28]; v<<=4; }
    return p;
}
static int send(const char *p, const char *end) {
    while (p<end) {
        word n=call3(SYS_WRITE,1,(word)p,end-p);
        if (n<=0 || n>end-p) return 0;
        p+=n;
    }
    return 1;
}
static void row(const char *tag, const word *cells, unsigned n) {
    char buf[160], *p=put(buf,"O16:");
    if (n>14) return;
    p=put(p,tag);
    for (unsigned i=0; i<n; ++i) { *p++=' '; p=hex(p,(u32)cells[i]); }
    *p++='\n'; (void)send(buf,p);
}
static int display_uname(void) {
    char u[6][65], buf[160], *p;
    if (call1(SYS_UNAME,(word)&u)!=0 || u[2][64]!=0 || u[4][64]!=0 ||
        u[0][0]!='L' || u[0][1]!='i' || u[0][2]!='n' || u[0][3]!='u' ||
        u[0][4]!='x' || u[0][5]!=0) return 0;
    p=put(buf,"O16:K Linux "); p=put(p,u[2]); *p++=' '; p=put(p,u[4]); *p++='\n';
    return send(buf,p);
}
static int select_case(void) {
    char tag=0;
    word fd=call3(SYS_OPEN,(word)"/fixture.bin",0,0);
    if (fd<3 || call3(SYS_READ,fd,(word)&tag,1)!=1 || call1(SYS_CLOSE,fd)!=0)
        return 0;
    wrong_round=tag=='P' ? -1 : tag=='N' ? 1 : -2;
    return wrong_round >= -1;
}
static word join_worker(struct worker *w) {
    for (unsigned i=0; i<32; ++i) {
        word tid=load(&w->child_tid);
        if (tid==0) return 0;
        word rc=futex_wait(&w->child_tid,tid,800000000);
        if (rc!=0 && rc!=-EAGAIN && rc!=-ETIMEDOUT) return rc;
    }
    return -ETIMEDOUT;
}
void guest_main(void) {
    word init[5], ids[2];
#define CHECK(p,n) do { if (!(p)) { const word code=(n); row("FAIL",&code,1); return; } } while (0)
    CHECK(display_uname() && select_case(), 1);
    init[0]=call0(SYS_GETPID); init[1]=call0(SYS_GETTID);
    init[2]=affinity(); init[3]=wrong_round;
    init[4]=futex_wait(&channels[0][0],14,0); /* Same address, wrong expected value. */
    row("I",init,5);
    CHECK(init[0]==1 && init[1]==1 && init[2]==1 && init[4]==-EAGAIN, 2);
    for (unsigned i=0; i<2; ++i) {
        struct worker *w=&workers[i];
        w->role=i;
        store(&w->child_tid,-1); /* Sentinel must be replaced and cleared by Linux. */
        for (unsigned j=0; j<STACK_SIZE; j+=4096) {
            /* Touch mapped pages before measuring the no-system-call window. */
            *(volatile byte *)&stacks[i][j]=(byte)(i+j);
        }
        ids[i]=new_worker(&stacks[i][STACK_SIZE],w,&w->parent_tid,&w->child_tid);
        CHECK(ids[i]>1 && ids[i]==w->parent_tid, 3+i);
    }
    CHECK(ids[0]!=ids[1], 5);
    store(&start_flag,1);
    for (unsigned i=0; i<2; ++i) {
        struct worker *w=&workers[i];
        word jr=join_worker(w);
        word v[]={i, ids[i], w->parent_tid, w->seen_tid, w->seen_child_tid,
                  w->seen_pid, w->aff_result, w->preempt_delta,
                  w->stack_ok, jr, load(&w->child_tid), w->error};
        row("T",v,sizeof v/sizeof *v);
        CHECK(jr==0 && !w->error && w->stack_ok && w->seen_tid==ids[i] &&
              w->seen_child_tid==ids[i], 6+i);
    }
    CHECK(workers[0].preempt_delta>0 || workers[1].preempt_delta>0, 8);
    row("S",phase,4);
    for (unsigned i=0; i<ROUND_COUNT; ++i) {
        const struct worker *w=&workers[i&1u], *k=&workers[1-(i&1u)];
        word v[]={i, i&1u, w->wait_rc[i], k->wake_rc[i], w->blocked[i],
                  load(&channels[i][0]), load(&channels[i][1]),
                  w->wake_rc[i], k->wait_rc[i]};
        row("F",v,sizeof v/sizeof *v);
    }
    row("DONE",init,1);
#undef CHECK
}
