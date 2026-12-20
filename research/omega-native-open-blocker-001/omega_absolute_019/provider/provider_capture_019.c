#include "provider_capture_019.h"

struct read_context {
    const struct p19_api *api;
    void *ctx;
    struct p19_row *row;
    p18_u32 calls;
};
static void zero(void *buffer,p18_u32 n) {
    unsigned char *p=(unsigned char *)buffer;
    while(n--) *p++=0;
}
static int live_handle(p18_u32 h) { return h!=0U && h!=P19_INVALID_HANDLE; }

static int read_step(void *context,unsigned char *out,p18_u32 q,
                      p18_u32 *got,p18_u32 *err) {
    struct read_context *c=(struct read_context *)context;
    struct p19_row *r=c->row;
    p18_u32 i=c->calls++;
    int ok;
    *got=*err=0U;
    r->attempted|=P19_READ;
    if(i>=P19_MAX_CALLS) return 0; /* application policy, not a CE failure code */
    ok=c->api->read(c->ctx,r->stream.handle,out,q,got,err);
    if(i<P19_CAPTURED_READS) {
        r->events[i].requested=q;
        r->events[i].returned=*got;
        r->events[i].success=(p18_u32)(ok!=0);
        r->events[i].error=*err;
    }
    return ok!=0;
}
static int one(const struct p19_api *api,void *c,p18_u32 slot,p18_u32 generation,
                p18_u32 expected,unsigned char *buffer,struct p19_row *row) {
    p18_u32 h=0U,lo=0U;
    int ok;
    struct read_context reader;
    struct p18_record *r=&row->stream;
    r->generation=generation;
    r->status=P18_ATTRIBUTES;
    row->attempted=P19_ATTRIBUTES;
    if(!api->attributes(c,slot,&row->attributes,&row->attr_error)) {
        r->error=row->attr_error;
        return 0;
    }
    row->succeeded|=P19_ATTRIBUTES;
    if((row->attributes&P19_DIRECTORY_ATTRIBUTE) ||
        (slot==0U && (!(row->attributes&P19_ROM_ATTRIBUTE) ||
                       (row->attributes&P19_ROMMODULE_ATTRIBUTE)))) return 0;
    row->attempted|=P19_OPEN;
    r->status=P18_OPEN_ERROR;
    if(!api->open(c,slot,&h,&row->open_error) || !live_handle(h)) {
        r->error=row->open_error;
        return 0;
    }
    r->handle=h;
    row->succeeded|=P19_OPEN;
    r->status=P18_BAD_LENGTH;
    row->attempted|=P19_SIZE;
    if(api->size(c,h,&lo,&row->size_hi,&row->size_error)) {
        row->succeeded|=P19_SIZE;
        r->declared=lo;
        if(!row->size_hi) {
            reader.api=api; reader.ctx=c; reader.row=row; reader.calls=0U;
            if(p18_stream(read_step,&reader,lo,expected,slot==0U ? P18_ROM_FIRST : 0U,buffer,r))
                row->succeeded|=P19_READ;
        }
    } else r->error=row->size_error;
    row->attempted|=P19_CLOSE;
    ok=api->close(c,h,&row->close_error);
    if(ok) row->succeeded|=P19_CLOSE;
    else if(r->status==P18_COMPLETE) {
        r->status=P18_CLOSE_ERROR;
        r->error=row->close_error;
    }
    return r->status==P18_COMPLETE && row->attempted==31U && row->succeeded==31U;
}

static int missing(const struct p19_api *api,void *ctx,struct p19_frame *f) {
    p18_u32 h=P19_INVALID_HANDLE;
    int ok;
    f->missing_attempted=1U;
    ok=api->open(ctx,1U,&h,&f->missing_error);
    if(ok && live_handle(h)) {
        f->missing_unexpected_handle=h;
        (void)api->close(ctx,h,&f->missing_close_error);
        return 0;
    }
    return !ok && h==P19_INVALID_HANDLE &&
        (f->missing_error==P19_ERROR_FILE_NOT_FOUND || f->missing_error==P19_ERROR_PATH_NOT_FOUND);
}

int p19_capture(const struct p19_api *api,void *ctx,p18_u32 hi,p18_u32 lo,
                 const p18_u32 *sizes,p18_u32 count,unsigned char *buffer,struct p19_frame *f) {
    p18_u32 i;
    if(!f) return 0;
    zero(f,sizeof(*f));
    if((!hi && !lo) || !(count==0U || (sizes && count==23U)) || !buffer || !api ||
        !api->attributes || !api->open || !api->size || !api->read || !api->close) return 0;
    f->magic=P19_FRAME_MAGIC; f->bytes=sizeof(*f);
    f->nonce_hi=hi; f->nonce_lo=lo; f->optical=(p18_u32)(count!=0U);
    for(i=0U;i<2U;i++) {
        f->count=i+1U;
        if(!one(api,ctx,0U,i+1U,P18_ROM_LENGTH,buffer,&f->row[i])) goto done;
    }
    if(!missing(api,ctx,f)) goto done;
    for(i=0U;i<count;i++) {
        f->count=i+3U;
        if(!one(api,ctx,i+2U,i+3U,sizes[i],buffer,&f->row[i+2U])) goto done;
    }
    f->all_complete=1U;
done:
    f->done=1U;
    return (int)f->all_complete;
}
