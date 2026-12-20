#include "provider_stream_018.h"

/* SHA-256 as specified by FIPS 180-4; used only to compare complete source
 * bytes. Keep streaming storage bounded and do not write the source. */
struct sha256 { p18_u32 st[8], used, bytes; unsigned char block[64]; };
static p18_u32 rotate(p18_u32 x, unsigned int n) { return (x >> n) | (x << (32U - n)); }
static p18_u32 read_be(const unsigned char *b) {
    return ((p18_u32)b[0] << 24) | ((p18_u32)b[1] << 16) | ((p18_u32)b[2] << 8) | b[3];
}
static void write_be(unsigned char *b, p18_u32 x) {
    b[0]=(unsigned char)(x>>24); b[1]=(unsigned char)(x>>16);
    b[2]=(unsigned char)(x>>8); b[3]=(unsigned char)x;
}
static void mix(struct sha256 *s) {
    static const p18_u32 k[64] = {
      0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
      0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
      0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
      0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
      0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
      0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
      0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
      0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
    };
    p18_u32 a,b,c,d,e,f,g,h,t,u,w[64],x,y;
    unsigned int i;
    for(i=0;i<16;i++) w[i]=read_be(s->block+4*i);
    for(i=16;i<64;i++) {
        x=w[i-15]; y=w[i-2];
        w[i]=w[i-16]+(rotate(x,7)^rotate(x,18)^(x>>3))+w[i-7]+(rotate(y,17)^rotate(y,19)^(y>>10));
    }
    a=s->st[0]; b=s->st[1]; c=s->st[2]; d=s->st[3]; e=s->st[4]; f=s->st[5]; g=s->st[6]; h=s->st[7];
    for(i=0;i<64;i++) {
        t=h+(rotate(e,6)^rotate(e,11)^rotate(e,25))+((e&f)^(~e&g))+k[i]+w[i];
        u=(rotate(a,2)^rotate(a,13)^rotate(a,22))+((a&b)^(a&c)^(b&c));
        h=g;g=f;f=e;e=d+t;d=c;c=b;b=a;a=t+u;
    }
    s->st[0]+=a;s->st[1]+=b;s->st[2]+=c;s->st[3]+=d;
    s->st[4]+=e;s->st[5]+=f;s->st[6]+=g;s->st[7]+=h;
}
static void sha_init(struct sha256 *s) {
    s->st[0]=0x6a09e667U;s->st[1]=0xbb67ae85U;s->st[2]=0x3c6ef372U;s->st[3]=0xa54ff53aU;
    s->st[4]=0x510e527fU;s->st[5]=0x9b05688cU;s->st[6]=0x1f83d9abU;s->st[7]=0x5be0cd19U;
    s->used=0U; s->bytes=0U;
}
static void sha_add(struct sha256 *s, const unsigned char *p, p18_u32 n) {
    s->bytes+=n;
    while(n--) {
        s->block[s->used++]=*p++;
        if(s->used==64U) { mix(s); s->used=0U; }
    }
}
static void sha_end(struct sha256 *s, unsigned char *out) {
    unsigned int i;
    s->block[s->used++]=0x80U;
    if(s->used>56U) {
        while(s->used<64U) s->block[s->used++]=0U;
        mix(s); s->used=0U;
    }
    while(s->used<56U) s->block[s->used++]=0U;
    write_be(s->block+56,s->bytes>>29);
    write_be(s->block+60,s->bytes<<3);
    mix(s);
    for(i=0;i<8;i++) write_be(out+4*i,s->st[i]);
}
static int request(p18_read f, void *c, unsigned char *buf, p18_u32 q,
                   struct p18_record *r, p18_u32 *n) {
    p18_u32 e=0U;
    *n=0U; ++r->reads;
    if(!f(c,buf,q,n,&e)) { r->error=e; return P18_IO_ERROR; }
    if(*n>q) return P18_PROTOCOL;
    return P18_COMPLETE;
}
int p18_stream(p18_read f, void *ctx, p18_u32 declared, p18_u32 expected,
               p18_u32 exact_first, unsigned char buf[P18_BLOCK], struct p18_record *r) {
    p18_u32 n,q,i;
    struct sha256 all, head;
    if(!r) return 0;
    r->declared=declared; r->consumed=r->reads=r->first=r->eof=r->error=0U;
    for(i=0;i<32U;i++) { r->prefix[i]=0U; r->digest[i]=0U; }
    r->status=P18_BAD_LENGTH;
    if(!f || !buf || declared>P18_MAX_LENGTH || declared!=expected ||
       (exact_first && (exact_first!=P18_ROM_FIRST || declared!=P18_ROM_LENGTH))) return 0;
    sha_init(&all);
    while(r->consumed<declared) {
        q=declared-r->consumed;
        if(exact_first && !r->reads) q=exact_first;
        if(q>P18_BLOCK) q=P18_BLOCK;
        r->status=request(f,ctx,buf,q,r,&n);
        if(r->status!=P18_COMPLETE) return 0;
        if(!n || (exact_first && n!=q)) { r->status=P18_EARLY_EOF; return 0; }
        if(r->reads==1U) {
            r->first=n;
            sha_init(&head); sha_add(&head,buf,n); sha_end(&head,r->prefix);
        }
        sha_add(&all,buf,n); r->consumed+=n;
    }
    r->status=request(f,ctx,buf,1U,r,&n);
    if(r->status!=P18_COMPLETE) return 0;
    if(n) { r->status=P18_EXTRA_BYTE; return 0; }
    r->eof=1U;
    sha_end(&all,r->digest);
    return 1;
}
