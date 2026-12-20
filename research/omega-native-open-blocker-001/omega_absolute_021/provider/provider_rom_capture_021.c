#include "provider_rom_capture_021.h"

struct observer {
    const struct p19_api *backend;
    void *context;
    struct p21_capsule *capsule;
    p18_u32 generation, active, copied[P21_ROM_COPIES];
};

void p21_clear(volatile unsigned char *p,p18_u32 n) {
    while(n--) *p++=0U;
}

static int attributes(void *ctx,p18_u32 slot,p18_u32 *attrs,p18_u32 *err) {
    struct observer *o=(struct observer *)ctx;
    return o->backend->attributes(o->context,slot,attrs,err);
}
static int opened(void *ctx,p18_u32 slot,p18_u32 *handle,p18_u32 *err) {
    struct observer *o=(struct observer *)ctx;
    int ok=o->backend->open(o->context,slot,handle,err);
    if(ok && slot==0U && *handle && *handle!=P19_INVALID_HANDLE &&
       !o->active && o->generation<P21_ROM_COPIES) {
        o->generation++;
        o->active=*handle;
    }
    return ok;
}
static int sized(void *ctx,p18_u32 handle,p18_u32 *lo,p18_u32 *hi,p18_u32 *err) {
    struct observer *o=(struct observer *)ctx;
    return o->backend->size(o->context,handle,lo,hi,err);
}
static int reading(void *ctx,p18_u32 handle,unsigned char *buf,p18_u32 q,
                   p18_u32 *got,p18_u32 *err) {
    struct observer *o=(struct observer *)ctx;
    int ok=o->backend->read(o->context,handle,buf,q,got,err);
    p18_u32 i,g,position;
    if(ok && o->active && o->active==handle && o->generation &&
       *got && *got<=q) {
        g=o->generation-1U;
        position=o->copied[g];
        if(*got<=P18_ROM_LENGTH-position) {
            for(i=0U;i<*got;i++) o->capsule->rom[g][position+i]=buf[i];
            o->copied[g]=position+*got;
        }
    }
    return ok;
}
static int closed(void *ctx,p18_u32 handle,p18_u32 *err) {
    struct observer *o=(struct observer *)ctx;
    int ok=o->backend->close(o->context,handle,err);
    if(handle==o->active) o->active=0U;
    return ok;
}

int p21_capture_rom(const struct p19_api *backend,void *context,p18_u32 hi,p18_u32 lo,
                    unsigned char work[P18_BLOCK],struct p21_capsule *capsule) {
    static const struct p19_api tee={attributes,opened,sized,reading,closed};
    struct observer o;
    int ok;
    if(!capsule) return 0;
    p21_clear((volatile unsigned char *)capsule,sizeof(*capsule));
    if(!backend || !backend->attributes || !backend->open || !backend->size ||
       !backend->read || !backend->close || !work || (!hi && !lo)) return 0;
    capsule->magic=P21_ROM_MAGIC;
    capsule->bytes=P21_CAPSULE_BYTES;
    o.backend=backend;
    o.context=context;
    o.capsule=capsule;
    o.generation=o.active=o.copied[0]=o.copied[1]=0U;
    ok=p19_capture(&tee,&o,hi,lo,0,0U,work,&capsule->lifecycle);
    p21_clear(work,P18_BLOCK);
    if(!ok || o.active || o.generation!=P21_ROM_COPIES ||
       !((o.copied[0]==P18_ROM_LENGTH) && (o.copied[1]==P18_ROM_LENGTH))) {
        p21_clear((volatile unsigned char *)capsule->rom,sizeof(capsule->rom));
        return 0;
    }
    capsule->retained=P21_ROM_COPIES;
    return 1;
}
