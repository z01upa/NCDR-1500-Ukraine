/* Compile only in the legitimate, matching target SDK. The application
 * opens existing control files read-only. It never launches or alters OEM
 * services, provisions a mount, modifies storage, or deploys itself. */
#if !defined(_WIN32_WCE)
#error A matching Windows CE SDK build configuration is required.
#else
#ifndef UNICODE
#define UNICODE 1
#endif
#ifndef _UNICODE
#define _UNICODE 1
#endif
#include <windows.h>
#include "provider_rom_capture_021.h"

#if _WIN32_WCE != 0x0212
#error This recipe targets the exported Windows CE 2.12 platform SDK.
#endif
typedef char sdk_abi_021[(sizeof(DWORD)==4 && sizeof(HANDLE)==4 &&
                          sizeof(WCHAR)==2) ? 1 : -1];
typedef char sdk_constants_021[(FILE_ATTRIBUTE_INROM==P19_ROM_ATTRIBUTE &&
               FILE_ATTRIBUTE_ROMMODULE==P19_ROMMODULE_ATTRIBUTE &&
               FILE_ATTRIBUTE_DIRECTORY==P19_DIRECTORY_ATTRIBUTE &&
               ERROR_FILE_NOT_FOUND==P19_ERROR_FILE_NOT_FOUND &&
               ERROR_PATH_NOT_FOUND==P19_ERROR_PATH_NOT_FOUND) ? 1 : -1];

static unsigned char work[P18_BLOCK];
static struct p21_capsule captured;
volatile struct p21_capsule P21_Observation;
volatile p18_u32 P21_ReadyMarker;
void P21_ObservationReady(void) { P21_ReadyMarker=P21_Observation.lifecycle.done; }

static LPCWSTR path_for(p18_u32 slot) {
    if(slot==0U) return L"\\Windows\\LK841_17.fnt";
    if(slot==1U) return L"\\Windows\\__OMEGA21_PROBE_ABSENT__.FNT";
    return NULL;
}

static int attrs_api(void *ctx,p18_u32 slot,p18_u32 *attrs,p18_u32 *error) {
    LPCWSTR path=path_for(slot);
    DWORD a;
    (void)ctx;
    if(!path) return 0;
    a=GetFileAttributesW(path);
    *attrs=(p18_u32)a;
    *error=a==(DWORD)-1 ? (p18_u32)GetLastError() : 0U;
    return a!=(DWORD)-1;
}
static int open_api(void *ctx,p18_u32 slot,p18_u32 *handle,p18_u32 *error) {
    LPCWSTR path=path_for(slot);
    HANDLE h;
    (void)ctx;
    if(!path) return 0;
    h=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    *handle=(p18_u32)h;
    *error=(h==INVALID_HANDLE_VALUE || !h) ? (p18_u32)GetLastError() : 0U;
    return h!=INVALID_HANDLE_VALUE && h!=NULL;
}
static int size_api(void *ctx,p18_u32 handle,p18_u32 *lo,p18_u32 *hi,p18_u32 *error) {
    DWORD upper=0U, low=GetFileSize((HANDLE)handle,&upper);
    (void)ctx;
    *lo=(p18_u32)low;
    *hi=(p18_u32)upper;
    *error=(low==(DWORD)-1) ? (p18_u32)GetLastError() : 0U;
    /* The pinned file is below the ambiguous 0xffffffff return value. */
    return low!=(DWORD)-1;
}
static int read_api(void *ctx,p18_u32 handle,unsigned char *bytes,p18_u32 q,
                    p18_u32 *got,p18_u32 *error) {
    DWORD n=0U;
    BOOL ok=ReadFile((HANDLE)handle,bytes,(DWORD)q,&n,NULL);
    (void)ctx;
    *got=(p18_u32)n;
    *error=ok ? 0U : (p18_u32)GetLastError();
    return ok!=0;
}
static int close_api(void *ctx,p18_u32 handle,p18_u32 *error) {
    BOOL ok=CloseHandle((HANDLE)handle);
    (void)ctx;
    *error=ok ? 0U : (p18_u32)GetLastError();
    return ok!=0;
}
static int parse_nonce(LPCWSTR s,p18_u32 *hi,p18_u32 *lo) {
    unsigned i;
    if(!s) return 0;
    *hi=*lo=0U;
    for(i=0U;i<16U;i++) {
        WCHAR c=s[i];
        p18_u32 v;
        if(c>=L'0' && c<=L'9') v=(p18_u32)(c-L'0');
        else if(c>=L'a' && c<=L'f') v=(p18_u32)(c-L'a')+10U;
        else if(c>=L'A' && c<=L'F') v=(p18_u32)(c-L'A')+10U;
        else return 0;
        if(i<8U) *hi=(*hi<<4)|v;
        else *lo=(*lo<<4)|v;
    }
    return s[16]==0 && (*hi || *lo);
}

int WINAPI WinMain(HINSTANCE instance,HINSTANCE prev,LPWSTR args,int show) {
    static const struct p19_api api={attrs_api,open_api,size_api,read_api,close_api};
    p18_u32 hi,lo,i;
    volatile unsigned char *out=(volatile unsigned char *)&P21_Observation;
    const unsigned char *in=(const unsigned char *)&captured;
    int ok;
    (void)instance; (void)prev; (void)show;
    if(!parse_nonce(args,&hi,&lo)) return 2;
    ok=p21_capture_rom(&api,NULL,hi,lo,work,&captured);
    for(i=0U;i<sizeof(captured);i++) out[i]=in[i];
    p21_clear((volatile unsigned char *)&captured,sizeof(captured));
    P21_ObservationReady();
    return !ok;
}
#endif
