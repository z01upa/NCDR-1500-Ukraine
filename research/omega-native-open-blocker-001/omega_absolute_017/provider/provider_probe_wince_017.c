/*
 * Source build only for an already working, authorized Windows CE test system
 * using the suitable official SDK. Never insert this into an OEM image.
 * Read-only ordinary filesystem client. There is no driver, service, hook,
 * volume command, arbitrary target path, or access to another process.
 * Capture the application-owned P17_Trace with the supported lab debugger
 * after P17_TraceReady; compiling /Od helps preserve this ordinary symbol.
 */

#ifndef _WIN32_WCE
#error A legitimate, matching Windows CE SDK is required.
#endif
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include "provider_probe_017.h"

typedef char p17_win32_handle[(sizeof(HANDLE) == sizeof(p17_u32)) ? 1 : -1];

static const WCHAR rom_path[] = L"\\Windows\\LK841_17.fnt";
static const WCHAR absent_path[] = L"\\Windows\\__OMEGA17_PROBE_ABSENT__.FNT";
static const WCHAR *const optical_path[] = {
    L"\\DB\\BNLZ.MP0", L"\\DB\\BNLZ.FEA", L"\\DB\\BNLZ.PDX", L"\\DB\\BNLZ.CTY", L"\\DB\\BNL.RD"
};
volatile p17_trace P17_Trace;
volatile p17_u32 P17_ReadyMarker;

void P17_TraceReady(void)
{
    P17_ReadyMarker = P17_Trace.done;
}

static int digit(WCHAR c)
{
    if (c >= L'0' && c <= L'9') return c - L'0';
    if (c >= L'a' && c <= L'f') return c - L'a' + 10;
    if (c >= L'A' && c <= L'F') return c - L'A' + 10;
    return -1;
}

static int root_char(WCHAR c)
{
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z') ||
        (c >= L'0' && c <= L'9') || c == L'_' || c == L'-' || c == L' ';
}

/* 16 nonzero hex digits, optionally one already mounted named volume root.
 * No device paths, separators, parent paths, or arbitrary filenames accepted. */
static int arguments(LPCWSTR command, WCHAR *root, p17_u32 *hi, p17_u32 *lo)
{
    unsigned int i;
    int d;
    if (!command) return 0;
    *hi = *lo = 0U;
    root[0] = 0;
    for (i = 0U; i < 16U; ++i) {
        d = digit(command[i]);
        if (d < 0) return 0;
        if (i < 8U) *hi = (*hi << 4) | (p17_u32)d;
        else *lo = (*lo << 4) | (p17_u32)d;
    }
    if (!*hi && !*lo) return 0;
    if (command[16] == 0) return 1;
    if (command[16] != L' ' || command[17] != L'\\') return 0;
    command += 17;
    root[0] = L'\\';
    for (i = 1U; i < 41U && command[i] != 0; ++i) {
        if (!root_char(command[i])) return 0;
        root[i] = command[i];
    }
    if (i < 2U || command[i] != 0 || root[1] == L' ' || root[i-1U] == L' ') return 0;
    root[i] = 0;
    return 1;
}

static void path_join(WCHAR *dst, LPCWSTR root, LPCWSTR name)
{
    while (*root) *dst++ = *root++;
    do { *dst++ = *name; } while (*name++);
}

static int event(p17_u32 op, p17_u32 role, p17_u32 g, HANDLE h,
                 p17_u32 offset, p17_u32 requested, p17_u32 returned,
                 p17_u32 error, p17_u32 payload, int ok)
{
    volatile p17_event *e;
    p17_u32 i = P17_Trace.count;
    if (i >= P17_EVENT_MAX) {
        if (!P17_Trace.first_failure) P17_Trace.first_failure = P17_UNSET;
        return 0;
    }
    e = &P17_Trace.event[i];
    e->op = op;
    e->role = role;
    e->generation = g;
    e->handle = (p17_u32)h;
    e->offset = offset;
    e->requested = requested;
    e->returned = returned;
    e->error = error;
    e->payload_offset = payload;
    P17_Trace.count = i + 1U;
    if (!ok && !P17_Trace.first_failure) P17_Trace.first_failure = i + 1U;
    return ok;
}

static int read_at(HANDLE h, p17_u32 role, p17_u32 g,
                   p17_u32 offset, p17_u32 amount, p17_u32 expected)
{
    DWORD ret, err, n = P17_UNSET;
    BOOL ok;
    p17_u32 begin = P17_Trace.used;
    unsigned char *target;
    ret = SetFilePointer(h, (LONG)offset, NULL, FILE_BEGIN);
    err = (ret == P17_UNSET) ? GetLastError() : 0U;
    if (!event(P17_SEEK, role, g, h, offset, 0U, ret, err, P17_UNSET, ret == offset))
        return 0;
    if (begin > P17_DATA_MAX || amount > P17_DATA_MAX - begin) {
        event(P17_READ, role, g, h, offset, amount, P17_UNSET, 0U, P17_UNSET, 0);
        return 0;
    }
    target = (unsigned char *)&P17_Trace.data[begin];
    ok = ReadFile(h, target, (DWORD)amount, &n, NULL);
    err = ok ? 0U : GetLastError();
    if (!ok || n > amount) {
        return event(P17_READ, role, g, h, offset, amount, P17_UNSET, err, P17_UNSET, 0);
    }
    P17_Trace.used = begin + (p17_u32)n;
    return event(P17_READ, role, g, h, offset, amount, n, err, begin, n == expected);
}

static int attrs(LPCWSTR path, p17_u32 role)
{
    DWORD a = GetFileAttributes(path);
    DWORD err = (a == P17_UNSET) ? GetLastError() : 0U;
    int ok = a != P17_UNSET && !(a & FILE_ATTRIBUTE_DIRECTORY);
    if (role == P17_ROM) {
        ok = ok && (a & FILE_ATTRIBUTE_INROM) && !(a & FILE_ATTRIBUTE_ROMMODULE);
    }
    return event(P17_ATTR, role, 0U, NULL, 0U, 0U, a, err, P17_UNSET, ok);
}

static int read_object(LPCWSTR path, p17_u32 role, p17_u32 g, int reopening)
{
    HANDLE h;
    DWORD length, err;
    BOOL ok;
    int good;
    h = CreateFile(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                   FILE_ATTRIBUTE_NORMAL, NULL);
    good = h != INVALID_HANDLE_VALUE && h != NULL;
    err = good ? 0U : GetLastError();
    if (!event(P17_OPEN, role, g, h, 0U, 0U, good ? 1U : 0U, err, P17_UNSET, good))
        return 0;

    length = GetFileSize(h, NULL);
    err = (length == P17_UNSET) ? GetLastError() : 0U;
    /* Restrict to a forward range representable by the ordinary seek API. */
    good = length < 0x80000000UL &&
        (role == P17_ROM ? length == P17_ROM_SIZE : length >= 2096U);
    good = event(P17_SIZE, role, g, h, 0U, 0U, length, err, P17_UNSET, good);
    if (good && role == P17_ROM) {
        good = read_at(h, role, g, 0U, P17_READ_HEAD, P17_READ_HEAD) &&
            read_at(h, role, g, P17_READ_HEAD, P17_READ_REST, P17_READ_REST);
        if (good && !reopening)
            good = read_at(h, role, g, length - 11U, 64U, 11U) &&
                read_at(h, role, g, length, 64U, 0U);
    } else if (good) {
        good = read_at(h, role, g, 0U, 64U, 64U) &&
            read_at(h, role, g, 2032U, 64U, 64U) &&
            read_at(h, role, g, length - 11U, 64U, 11U) &&
            read_at(h, role, g, length, 64U, 0U);
    }

    ok = CloseHandle(h);
    err = ok ? 0U : GetLastError();
    return event(P17_CLOSE, role, g, h, 0U, 0U, ok ? 1U : 0U, err, P17_UNSET, ok) && good;
}

static int absent(void)
{
    HANDLE h = CreateFile(absent_path, GENERIC_READ, FILE_SHARE_READ, NULL,
                          OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD err = (h == INVALID_HANDLE_VALUE || h == NULL) ? GetLastError() : 0U;
    int no_file = h == INVALID_HANDLE_VALUE &&
        (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND);
    event(P17_MISSING, P17_ROM, 0U, h, 0U, 0U, no_file ? 0U : 1U, err, P17_UNSET, no_file);
    if (h != INVALID_HANDLE_VALUE && h != NULL) (void)CloseHandle(h);
    return no_file;
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE previous, LPWSTR command, int show)
{
    WCHAR root[42], path[64];
    p17_u32 hi, lo, i;
    volatile unsigned char *raw = (volatile unsigned char *)&P17_Trace;
    (void)instance; (void)previous; (void)show;
    if (!arguments(command, root, &hi, &lo)) return 2;

    for (i = 0U; i < sizeof(P17_Trace); ++i) raw[i] = 0U;
    P17_Trace.magic = P17_MAGIC;
    P17_Trace.version = P17_VERSION;
    P17_Trace.frame_size = sizeof(P17_Trace);
    P17_Trace.nonce_hi = hi;
    P17_Trace.nonce_lo = lo;
/* By default these fields remain unobserved; an independent debugger
     * associates the actual process/thread with this app's observation.
     * Enable only if the matching OEM SDK documents these exact APIs. */
#ifdef P17_MEASURE_PUBLIC_IDS
    P17_Trace.pid = GetCurrentProcessId();
    P17_Trace.tid = GetCurrentThreadId();
#endif
    P17_Trace.optical_requested = root[0] ? 1U : 0U;
    if (!attrs(rom_path, P17_ROM) || !read_object(rom_path, P17_ROM, 1U, 0) ||
        !read_object(rom_path, P17_ROM, 2U, 1) || !absent())
        goto finish;
    if (root[0]) {
        for (i = 0U; i < sizeof(optical_path) / sizeof(optical_path[0]); ++i) {
            path_join(path, root, optical_path[i]);
            if (!attrs(path, P17_MP0 + i) || !read_object(path, P17_MP0 + i, 3U + i, 0)) break;
        }
    }
finish:
    P17_Trace.done = 1U;
    P17_TraceReady();
    return P17_Trace.first_failure ? 1 : 0;
}
