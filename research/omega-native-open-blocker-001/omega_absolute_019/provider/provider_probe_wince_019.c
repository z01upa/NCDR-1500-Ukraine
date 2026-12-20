/* Only for an authorized, already running, matching Windows CE target
 * with the official SDK and normal CRT startup. No medium or firmware writes. */
#if !defined(_WIN32_WCE)
#error This application needs the matching Windows CE SDK and compiler.
#endif
#define UNICODE 1
#define _UNICODE 1
#include <windows.h>
#include "provider_capture_019.h"

typedef char p19_sdk_abi[(sizeof(DWORD)==4 && sizeof(HANDLE)==4 && sizeof(WCHAR)==2) ? 1 : -1];
typedef char p19_sdk_constants[(FILE_ATTRIBUTE_INROM==P19_ROM_ATTRIBUTE &&
                 FILE_ATTRIBUTE_ROMMODULE==P19_ROMMODULE_ATTRIBUTE &&
                 FILE_ATTRIBUTE_DIRECTORY==P19_DIRECTORY_ATTRIBUTE &&
                 ERROR_FILE_NOT_FOUND==P19_ERROR_FILE_NOT_FOUND &&
                 ERROR_PATH_NOT_FOUND==P19_ERROR_PATH_NOT_FOUND) ? 1 : -1];
struct member { LPCWSTR path; p18_u32 bytes; };
#include "provider_db_018.h"
static unsigned char work[P18_BLOCK];
static struct p19_frame captured;
volatile struct p19_frame P19_Observation;
volatile p18_u32 P19_ReadyMarker;
void P19_ObservationReady(void) { P19_ReadyMarker=P19_Observation.done; }

static int hex(WCHAR c) {
    if(c>=L'0' && c<=L'9') return (int)(c-L'0');
    if(c>=L'a' && c<=L'f') return (int)(c-L'a'+10);
    if(c>=L'A' && c<=L'F') return (int)(c-L'A'+10);
    return -1;
}
static int arguments(LPCWSTR c,WCHAR out[42],p18_u32 *hi,p18_u32 *lo) {
    unsigned i;
    int v;
    *hi=*lo=0U; out[0]=0;
    if(!c) return 0;
    for(i=0;i<16;i++) {
        v=hex(c[i]);
        if(v<0) return 0;
        if(i<8) *hi=(*hi<<4)|(p18_u32)v;
        else *lo=(*lo<<4)|(p18_u32)v;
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
static LPCWSTR path_for(void *context,p18_u32 slot,WCHAR out[64]) {
    LPCWSTR root=(LPCWSTR)context,n;
    WCHAR *p=out;
    if(slot==0U) return L"\\Windows\\LK841_17.fnt";
    if(slot==1U) return L"\\Windows\\__OMEGA19_PROBE_ABSENT__.FNT";
    if(slot>=25U || !root || !*root) return NULL;
    n=db[slot-2U].path;
    while(*root) *p++=*root++;
    do { *p++=*n; } while(*n++);
    return out;
}
static int attr_api(void *ctx,p18_u32 slot,p18_u32 *attrs,p18_u32 *error) {
    WCHAR p[64];
    LPCWSTR path=path_for(ctx,slot,p);
    DWORD a;
    if(!path) { *error=ERROR_INVALID_PARAMETER; return 0; }
    a=GetFileAttributesW(path);
    *attrs=(p18_u32)a; *error=a==(DWORD)-1 ? (p18_u32)GetLastError() : 0U;
    return a!=(DWORD)-1;
}
static int open_api(void *ctx,p18_u32 slot,p18_u32 *handle,p18_u32 *error) {
    WCHAR p[64];
    LPCWSTR path=path_for(ctx,slot,p);
    HANDLE h;
    if(!path) { *error=ERROR_INVALID_PARAMETER; return 0; }
    h=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    *handle=(p18_u32)h;
    *error=(h==INVALID_HANDLE_VALUE || !h) ? (p18_u32)GetLastError() : 0U;
    return h!=INVALID_HANDLE_VALUE && h!=NULL;
}
static int size_api(void *ctx,p18_u32 handle,p18_u32 *lo,p18_u32 *hi,p18_u32 *error) {
    DWORD upper=0U;
    DWORD low=GetFileSize((HANDLE)handle,&upper);
    (void)ctx;
    *lo=(p18_u32)low; *hi=(p18_u32)upper;
    *error=(low==(DWORD)-1) ? (p18_u32)GetLastError() : 0U;
    /* The observation's supported files are bounded below 0x7fffffff. */
    return low!=(DWORD)-1;
}
static int read_api(void *ctx,p18_u32 handle,unsigned char *bytes,p18_u32 cap,
                    p18_u32 *got,p18_u32 *error) {
    DWORD n=0;
    BOOL ok=ReadFile((HANDLE)handle,bytes,(DWORD)cap,&n,NULL);
    (void)ctx;
    *got=(p18_u32)n; *error=ok ? 0U : (p18_u32)GetLastError();
    return ok!=0;
}
static int close_api(void *ctx,p18_u32 handle,p18_u32 *error) {
    BOOL ok=CloseHandle((HANDLE)handle);
    (void)ctx;
    *error=ok ? 0U : (p18_u32)GetLastError();
    return ok!=0;
}
int WINAPI WinMain(HINSTANCE instance,HINSTANCE prev,LPWSTR c,int show) {
    static const struct p19_api api={attr_api,open_api,size_api,read_api,close_api};
    p18_u32 hi,lo,i,sizes[23];
    WCHAR root[42];
    volatile unsigned char *to=(volatile unsigned char *)&P19_Observation;
    const unsigned char *from=(const unsigned char *)&captured;
    int ok;
    (void)instance; (void)prev; (void)show;
    if(!arguments(c,root,&hi,&lo)) return 2;
    for(i=0;i<23U;i++) sizes[i]=db[i].bytes;
    ok=p19_capture(&api,root,hi,lo,sizes,root[0] ? 23U : 0U,work,&captured);
    for(i=0;i<sizeof(captured);i++) to[i]=from[i];
    P19_ObservationReady();
    return !ok;
}
