/* Ordinary read-only application for a licensed, matching SDK and a permitted
 * already working target. Do not inject into firmware or use it on a device
 * where ordinary app execution is unsupported. No mount, media, or device
 * control. Export only this app's private data with an authorized debugger. */
#if !defined(_WIN32_WCE)
#error This application needs the matching Windows CE SDK and compiler.
#endif
#define UNICODE 1
#define _UNICODE 1
#include <windows.h>
#include "provider_stream_018.h"

typedef char p18_size_of_handle[(sizeof(HANDLE)==4 && sizeof(DWORD)==4 && sizeof(WCHAR)==2) ? 1 : -1];
struct member { LPCWSTR path; p18_u32 bytes; };
#include "provider_db_018.h"

static unsigned char buffer[P18_BLOCK];
volatile struct p18_frame P18_Observation;
volatile p18_u32 P18_ReadyMarker;
void P18_ObservationReady(void) { P18_ReadyMarker = P18_Observation.done; }

static int hex(WCHAR c) {
    if(c>=L'0' && c<=L'9') return (int)(c-L'0');
    if(c>=L'a' && c<=L'f') return (int)(c-L'a'+10);
    if(c>=L'A' && c<=L'F') return (int)(c-L'A'+10);
    return -1;
}
static int command_args(LPCWSTR c, WCHAR out[42], p18_u32 *hi, p18_u32 *lo) {
    unsigned i;
    int value;
    *hi=*lo=0U; out[0]=0;
    if(!c) return 0;
    for(i=0;i<16;i++) {
        value=hex(c[i]);
        if(value<0) return 0;
        if(i<8) *hi=(*hi<<4)|(p18_u32)value;
        else *lo=(*lo<<4)|(p18_u32)value;
    }
    if(!*hi && !*lo) return 0;
    if(!c[16]) return 1;
    if(c[16]!=L' ' || c[17]!=L'\\') return 0;
    c+=17; out[0]=L'\\';
    for(i=1;i<41 && c[i];i++) {
        WCHAR w=c[i];
        if(!((w>=L'A'&&w<=L'Z') || (w>=L'a'&&w<=L'z') ||
             (w>=L'0'&&w<=L'9') || w==L'_' || w==L'-' || w==L' ')) return 0;
        out[i]=w;
    }
    if(i<2 || c[i] || out[1]==L' ' || out[i-1]==L' ') return 0;
    out[i]=0;
    return 1;
}
static void join(WCHAR dst[64], LPCWSTR root, LPCWSTR name) {
    while(*root) *dst++=*root++;
    do { *dst++=*name; } while(*name++);
}
static int ordinary_read(void *h, unsigned char *bytes, p18_u32 capacity,
                         p18_u32 *got, p18_u32 *error) {
    DWORD n=0;
    BOOL ok=ReadFile((HANDLE)h,bytes,(DWORD)capacity,&n,NULL);
    *got=(p18_u32)n;
    *error=ok ? 0U : (p18_u32)GetLastError();
    return ok!=0;
}
static HANDLE read_only(LPCWSTR f) {
    return CreateFileW(f,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
}
static int observe(LPCWSTR path, p18_u32 size, p18_u32 generation, int rom) {
    struct p18_record rec;
    HANDLE h;
    DWORD d;
    p18_u32 i;
    volatile unsigned char *dst;
    unsigned char *raw=(unsigned char *)&rec;
    for(i=0;i<sizeof(rec);i++) raw[i]=0U;
    rec.generation=generation;
    d=GetFileAttributesW(path);
    if(d==(DWORD)-1 || (d&FILE_ATTRIBUTE_DIRECTORY) ||
        (rom && (!(d&FILE_ATTRIBUTE_INROM) || (d&FILE_ATTRIBUTE_ROMMODULE)))) {
        rec.status=P18_ATTRIBUTES; rec.error=d==(DWORD)-1 ? GetLastError() : 0U;
    } else {
        h=read_only(path);
        if(h==INVALID_HANDLE_VALUE || !h) {
            rec.status=P18_OPEN_ERROR; rec.error=GetLastError();
        } else {
            rec.handle=(p18_u32)h;
            d=GetFileSize(h,NULL);
            if(d==(DWORD)-1) {
                rec.status=P18_BAD_LENGTH; rec.error=GetLastError();
            } else {
                (void)p18_stream(ordinary_read,h,(p18_u32)d,size,rom ? P18_ROM_FIRST : 0U,buffer,&rec);
            }
            if(!CloseHandle(h) && rec.status==P18_COMPLETE) {
                rec.status=P18_CLOSE_ERROR; rec.error=GetLastError();
            }
        }
    }
    dst=(volatile unsigned char *)&P18_Observation.object[generation-1U];
    for(i=0;i<sizeof(rec);i++) dst[i]=raw[i];
    P18_Observation.count=generation;
    return rec.status==P18_COMPLETE;
}
static int check_absent(void) {
    HANDLE h=read_only(L"\\Windows\\__OMEGA18_PROBE_ABSENT__.FNT");
    DWORD err=0;
    if(h==INVALID_HANDLE_VALUE || !h) err=GetLastError();
    else (void)CloseHandle(h);
    P18_Observation.missing_error=(p18_u32)err;
    P18_Observation.missing_pass=h==INVALID_HANDLE_VALUE && (err==ERROR_FILE_NOT_FOUND || err==ERROR_PATH_NOT_FOUND);
    return P18_Observation.missing_pass!=0;
}
int WINAPI WinMain(HINSTANCE instance, HINSTANCE prev, LPWSTR c, int show) {
    static const WCHAR rom[]=L"\\Windows\\LK841_17.fnt";
    WCHAR root[42], path[64];
    p18_u32 hi,lo,i;
    volatile unsigned char *raw=(volatile unsigned char *)&P18_Observation;
    (void)instance; (void)prev; (void)show;
    if(!command_args(c,root,&hi,&lo)) return 2;
    for(i=0;i<sizeof(P18_Observation);i++) raw[i]=0U;
    P18_Observation.magic=P18_FRAME_MAGIC; P18_Observation.bytes=sizeof(P18_Observation);
    P18_Observation.nonce_hi=hi; P18_Observation.nonce_lo=lo;
    P18_Observation.optical=root[0]!=0;
    if(!observe(rom,P18_ROM_LENGTH,1U,1) || !observe(rom,P18_ROM_LENGTH,2U,1) || !check_absent()) goto done;
    if(root[0]) for(i=0;i<23U;i++) {
        join(path,root,db[i].path);
        if(!observe(path,db[i].bytes,i+3U,0)) goto done;
    }
    P18_Observation.all_complete=1U;
done:
    P18_Observation.done=1U;
    P18_ObservationReady();
    return !P18_Observation.all_complete;
}
