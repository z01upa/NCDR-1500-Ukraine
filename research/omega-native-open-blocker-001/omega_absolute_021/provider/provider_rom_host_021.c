/* Author-generated HOST test data only. No OEM API or fixture. */
#include <stdio.h>
#include <string.h>
#include "provider_rom_capture_021.h"

struct context {
    const char *mode;
    p18_u32 count, token, cursor, reads;
};
static int mode_is(const struct context *c,const char *s) { return !strcmp(c->mode,s); }
static int attrs(void *ctx,p18_u32 slot,p18_u32 *a,p18_u32 *e) {
    (void)ctx;
    if(slot!=0U) return 0;
    *a=P19_ROM_ATTRIBUTE; *e=0U;
    return 1;
}
static int opened(void *ctx,p18_u32 slot,p18_u32 *h,p18_u32 *e) {
    struct context *c=(struct context *)ctx;
    if(slot==1U) {
        *h=P19_INVALID_HANDLE; *e=mode_is(c,"absent-denied") ? 5U : 2U;
        return 0;
    }
    if(slot!=0U || c->token) return 0;
    c->count++;
    c->token=mode_is(c,"distinct-handle") ? 0x0200U+c->count : 0x0200U;
    c->cursor=c->reads=0U;
    *h=c->token; *e=0U;
    return 1;
}
static int sized(void *ctx,p18_u32 h,p18_u32 *lo,p18_u32 *hi,p18_u32 *e) {
    struct context *c=(struct context *)ctx;
    if(h!=c->token || !h) return 0;
    *lo=P18_ROM_LENGTH; *hi=*e=0U;
    if(mode_is(c,"oversize") && c->count==2U) *hi=1U;
    return 1;
}
static int reading(void *ctx,p18_u32 h,unsigned char *buf,p18_u32 q,
                   p18_u32 *n,p18_u32 *e) {
    struct context *c=(struct context *)ctx;
    p18_u32 i,index;
    if(h!=c->token || !h) return 0;
    c->reads++;
    *e=0U;
    if(c->cursor==P18_ROM_LENGTH) {
        *n=mode_is(c,"extra-byte") && c->count==2U ? 1U : 0U;
        if(*n) *buf=0x42U;
        return 1;
    }
    if(mode_is(c,"overreported") && c->count==2U && c->reads==2U) {
        *n=q+1U;
        return 1;
    }
    *n=q;
    if(mode_is(c,"short-tail") && c->count==2U && c->reads==2U) --*n;
    for(i=0U;i<*n;i++) {
        index=c->cursor+i;
        buf[i]=(unsigned char)((37U*index+index/251U+11U)%256U);
        if(mode_is(c,"different-tail") && c->count==2U && index==6662U) buf[i]^=1U;
    }
    c->cursor+=*n;
    return 1;
}
static int closed(void *ctx,p18_u32 h,p18_u32 *error) {
    struct context *c=(struct context *)ctx;
    if(h!=c->token || !h) return 0;
    c->token=0U;
    if(mode_is(c,"close-failed") && c->count==2U) { *error=5U; return 0; }
    *error=0U;
    return 1;
}
int main(int argc,char **argv) {
    static struct p21_capsule capsule;
    static unsigned char work[P18_BLOCK];
    struct context c;
    static const struct p19_api api={attrs,opened,sized,reading,closed};
    p18_u32 i;
    if(argc!=2) return 2;
    memset(&c,0,sizeof(c));
    memset(&capsule,0x99,sizeof(capsule));
    memset(work,0x99,sizeof(work));
    c.mode=argv[1];
    (void)p21_capture_rom(&api,&c,0x10203040U,0x50607080U,work,&capsule);
    for(i=0U;i<P18_BLOCK;i++) if(work[i]) return 4;
    if(c.token) return 5;
    return fwrite(&capsule,1,sizeof(capsule),stdout)==sizeof(capsule) ? 0 : 3;
}
