/* Authored Unicode Win32 reference probe. It does not load any CE/OEM code.
 * The caller provides the ordinary fixture in the process's working directory.
 * Standard stdout is only the trace transport; the file test uses Win32 APIs.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define FULL 6663u
#define PREFIX 64u
#define TAIL 11u

static const WCHAR fixture[] = L"fixture-\x0407-\x03a9.bin";
static const WCHAR absent[] = L"absent-\x0407-\x03a9.bin";
static const char *session;
static unsigned seq;

static LONG current(HANDLE h)
{
    DWORD pos = SetFilePointer(h, 0, NULL, FILE_CURRENT);
    return pos == INVALID_SET_FILE_POINTER ? -1 : (LONG)pos;
}

/* Trace every call including outcome, immediate Win32 error, and real offset.
 * Offset -1 means not applicable, not a synthetic state. */
static void log_call(const char *step, unsigned generation, HANDLE h, long request,
                     BOOL ok, DWORD error, LONG before, LONG after,
                     DWORD count, const unsigned char *bytes)
{
    DWORD i;
    printf("%u %s %lu %lu %s %u %llx %ld %d %lu %ld %ld %lu ",
           ++seq, session, (unsigned long)GetCurrentProcessId(),
           (unsigned long)GetCurrentThreadId(), step, generation,
           (unsigned long long)(uintptr_t)h, request, !!ok,
           (unsigned long)error, (long)before, (long)after, (unsigned long)count);
    if (count == 0 || bytes == NULL) putchar('-');
    else {
        for (i = 0; i < count; ++i) printf("%02x", (unsigned)bytes[i]);
    }
    putchar('\n');
}

static HANDLE open_file(const char *step, unsigned generation,
                        const WCHAR *path, DWORD share)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, share, NULL, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    BOOL ok = h != INVALID_HANDLE_VALUE;
    DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    log_call(step, generation, h, (long)share, ok, error, -1, ok ? current(h) : -1,
             0, NULL);
    return h;
}

static BOOL read_file(const char *step, unsigned generation, HANDLE h,
                      DWORD request, BOOL still_open)
{
    unsigned char bytes[FULL];
    DWORD got = 0xffffffffu;
    LONG before;
    BOOL ok;
    DWORD error;
    if (request > sizeof(bytes)) return FALSE;
    before = still_open ? current(h) : -1;
    memset(bytes, 0x36, sizeof(bytes));
    ok = ReadFile(h, bytes, request, &got, NULL);
    error = ok ? ERROR_SUCCESS : GetLastError();
    if (got > request) {
        fprintf(stderr, "invalid returned byte count for %s\n", step);
        return FALSE;
    }
    log_call(step, generation, h, (long)request, ok, error, before,
             still_open ? current(h) : -1, got, ok ? bytes : NULL);
    return TRUE;
}

static void seek_file(const char *step, unsigned generation, HANDLE h,
                      LONG distance, DWORD method)
{
    LONG before = current(h);
    DWORD result = SetFilePointer(h, distance, NULL, method);
    BOOL ok = result != INVALID_SET_FILE_POINTER;
    DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    log_call(step, generation, h, (long)distance, ok, error, before, current(h), 0,
             NULL);
}

static BOOL close_file(const char *step, unsigned generation, HANDLE h)
{
    LONG before = current(h);
    BOOL ok = CloseHandle(h);
    DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    log_call(step, generation, h, 0, ok, error, before, -1, 0, NULL);
    return ok;
}

int main(int argc, char **argv)
{
    HANDLE primary, conflict, peer, not_found, reopened;
    if (argc != 2 || strlen(argv[1]) != 32 ||
        strspn(argv[1], "0123456789abcdef") != 32 || sizeof(HANDLE) != 8) {
        fputs("expected 32 lower-case hex session chars and a Win64 build\n", stderr);
        return 2;
    }
    session = argv[1];
    primary = open_file("open-primary", 1, fixture, FILE_SHARE_READ);
    if (primary == INVALID_HANDLE_VALUE ||
        !read_file("read-prefix", 1, primary, PREFIX, TRUE)) return 3;

    /* A failed share probe must not consume h1 or advance its position. */
    conflict = open_file("open-exclusive", 0, fixture, 0);
    if (conflict != INVALID_HANDLE_VALUE) {
        CloseHandle(conflict);
        CloseHandle(primary);
        return 4;
    }
    peer = open_file("open-peer", 2, fixture, FILE_SHARE_READ);
    if (peer == INVALID_HANDLE_VALUE ||
        !read_file("read-peer", 2, peer, TAIL, TRUE) ||
        !close_file("close-peer", 2, peer)) return 5;
    if (!read_file("read-rest", 1, primary, FULL - PREFIX, TRUE) ||
        !read_file("read-eof", 1, primary, 1, TRUE)) return 6;
    seek_file("seek-tail", 1, primary, -(LONG)TAIL, FILE_END);
    if (!read_file("read-tail", 1, primary, TAIL + 8u, TRUE) ||
        !read_file("read-tail-eof", 1, primary, 1, TRUE)) return 7;
    seek_file("seek-before-start", 1, primary, -1, FILE_BEGIN);

    /* Before creating any replacement handle, check that CloseHandle really
     * invalidated the ordinary file object for this caller. */
    if (!close_file("close-primary", 1, primary) ||
        !read_file("read-closed", 1, primary, 1, FALSE)) return 8;

    not_found = open_file("open-missing", 0, absent, FILE_SHARE_READ);
    if (not_found != INVALID_HANDLE_VALUE) {
        CloseHandle(not_found);
        return 9;
    }
    reopened = open_file("reopen", 3, fixture, FILE_SHARE_READ);
    if (reopened == INVALID_HANDLE_VALUE ||
        !read_file("read-reopen", 3, reopened, FULL, TRUE) ||
        !close_file("close-reopen", 3, reopened)) return 10;
    return ferror(stdout) ? 11 : 0;
}
