/*
 * Read-only ordinary Windows CE lab program. Use a compatible SH-4 WinCE SDK,
 * an already working authorized lab guest and its supported debugger.
 * No kernel calls, hooks, services, device opening, writes or firmware changes.
 * At MF7_WitnessReady (compile /Od), capture MF7_Witness as a raw 352-byte
 * memory range before allowing the process to exit. See ROM-PROBE.uk.md.
 */
#ifndef _WIN32_WCE
#error Build only for an authorized Windows CE laboratory target.
#endif
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include "rom_probe_abi.h"

typedef char mf7_native_handle_has_4[(sizeof(HANDLE) == 4) ? 1 : -1];

static const WCHAR control_path[] = L"\\Windows\\LK841_17.fnt";
static const WCHAR missing_path[] = L"\\Windows\\__OMEGA_007_ABSENT_9A371EDB__.FNT";
static const mf7_u32 offsets[MF7_SAMPLE_COUNT] = {0U, MF7_FILE_SIZE - 11U, MF7_FILE_SIZE};
static const mf7_u32 counts[MF7_SAMPLE_COUNT] = {MF7_READ_SIZE, 11U, 0U};
volatile mf7_witness MF7_Witness;
volatile mf7_u32 MF7_ReadyMarker;

/* C/SH-4 symbol to set a normal debugger breakpoint on. No debugger API. */
void MF7_WitnessReady(void)
{
    MF7_ReadyMarker = MF7_Witness.phase;
}

static int nonce(LPCWSTR text, mf7_u32 *hi, mf7_u32 *lo)
{
    unsigned int i, v;
    WCHAR c;
    *hi = *lo = 0U;
    for (i = 0U; i != 16U; ++i) {
        c = text[i];
        if (c >= L'0' && c <= L'9') v = (unsigned int)(c - L'0');
        else if (c >= L'a' && c <= L'f') v = (unsigned int)(c - L'a') + 10U;
        else if (c >= L'A' && c <= L'F') v = (unsigned int)(c - L'A') + 10U;
        else return 0;
        if (i < 8U) *hi = (*hi << 4) | v;
        else *lo = (*lo << 4) | v;
    }
    return text[16] == 0 && (*hi != 0U || *lo != 0U);
}

static void fail_at(mf7_u32 phase)
{
    if (MF7_Witness.first_fault == 0U) MF7_Witness.first_fault = phase;
}

static int observed_read(HANDLE h, unsigned int slot)
{
    DWORD n = MF7_UNSET, r, err;
    BOOL ok;
    unsigned int i;
    unsigned char raw[MF7_READ_SIZE];
    volatile mf7_sample *s = &MF7_Witness.samples[slot];
    mf7_u32 seek = MF7_SEEK_HEAD + 2U * slot;
    for (i = 0U; i != sizeof(raw); ++i) raw[i] = MF7_FILL;
    MF7_Witness.phase = seek;
    r = SetFilePointer(h, (LONG)offsets[slot], NULL, FILE_BEGIN);
    err = (r == MF7_UNSET) ? GetLastError() : 0U;
    s->seek_return = r;
    s->seek_error = err;
    if (r != offsets[slot] || err != 0U) {
        fail_at(seek);
        return 0;
    }
    MF7_Witness.phase = seek + 1U;
    ok = ReadFile(h, raw, MF7_READ_SIZE, &n, NULL);
    err = ok ? 0U : GetLastError();
    s->read_success = ok ? 1U : 0U;
    s->read_count = n;
    s->read_error = err;
    for (i = 0U; i != sizeof(raw); ++i) s->payload[i] = raw[i];
    if (!ok || n != counts[slot]) {
        fail_at(seek + 1U);
        return 0;
    }
    return 1;
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE previous, LPWSTR command, int show)
{
    volatile unsigned char *v = (volatile unsigned char *)&MF7_Witness;
    mf7_u32 hi, lo;
    unsigned int i, j;
    DWORD ret, err;
    BOOL ok;
    HANDLE h;
    (void)instance; (void)previous; (void)show;
    if (!command || !nonce(command, &hi, &lo)) return 2;

    /* Startup and data in our own address space only. No writes to OS state. */
    for (i = 0U; i != sizeof(MF7_Witness); ++i) v[i] = 0xffU;
    MF7_Witness.magic = MF7_MAGIC;
    MF7_Witness.version = MF7_VERSION;
    MF7_Witness.frame_size = MF7_SIZE;
    MF7_Witness.phase = MF7_INIT;
    MF7_Witness.nonce_hi = hi;
    MF7_Witness.nonce_lo = lo;
    MF7_Witness.first_fault = 0U;
    for (i = 0U; i != MF7_SAMPLE_COUNT; ++i) {
        MF7_Witness.samples[i].offset = offsets[i];
        MF7_Witness.samples[i].requested = MF7_READ_SIZE;
        for (j = 0U; j != MF7_READ_SIZE; ++j) MF7_Witness.samples[i].payload[j] = MF7_FILL;
    }

    MF7_Witness.phase = MF7_ATTRIBUTES;
    ret = GetFileAttributes(control_path);
    err = (ret == MF7_UNSET) ? GetLastError() : 0U;
    MF7_Witness.attributes = ret;
    MF7_Witness.attributes_error = err;
    if (ret == MF7_UNSET || !(ret & FILE_ATTRIBUTE_INROM) ||
        (ret & (FILE_ATTRIBUTE_ROMMODULE | FILE_ATTRIBUTE_DIRECTORY))) {
        fail_at(MF7_ATTRIBUTES);
        goto done;
    }

    MF7_Witness.phase = MF7_OPEN;
    h = CreateFile(control_path, GENERIC_READ, FILE_SHARE_READ, NULL,
                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    err = (h == INVALID_HANDLE_VALUE || h == NULL) ? GetLastError() : 0U;
    MF7_Witness.handle = (mf7_u32)h;
    MF7_Witness.open_error = err;
    if (h == INVALID_HANDLE_VALUE || h == NULL) {
        fail_at(MF7_OPEN);
        goto done;
    }

    MF7_Witness.phase = MF7_FILE_SIZE_PHASE;
    ret = GetFileSize(h, NULL);
    err = (ret == MF7_UNSET) ? GetLastError() : 0U;
    MF7_Witness.file_size = ret;
    MF7_Witness.size_error = err;
    if (ret != MF7_FILE_SIZE || err != 0U) fail_at(MF7_FILE_SIZE_PHASE);
    else for (i = 0U; i != MF7_SAMPLE_COUNT; ++i)
        if (!observed_read(h, i)) break;

    MF7_Witness.phase = MF7_CLOSE;
    ok = CloseHandle(h);
    err = ok ? 0U : GetLastError();
    MF7_Witness.close_success = ok ? 1U : 0U;
    MF7_Witness.close_error = err;
    if (!ok) fail_at(MF7_CLOSE);
    if (MF7_Witness.first_fault != 0U) goto done;

    MF7_Witness.phase = MF7_MISSING;
    h = CreateFile(missing_path, GENERIC_READ, FILE_SHARE_READ, NULL,
                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    err = (h == INVALID_HANDLE_VALUE || h == NULL) ? GetLastError() : 0U;
    MF7_Witness.missing_handle = (mf7_u32)h;
    MF7_Witness.missing_error = err;
    if (h != INVALID_HANDLE_VALUE || (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND))
        fail_at(MF7_MISSING);
    if (h != INVALID_HANDLE_VALUE && h != NULL) {
        MF7_Witness.phase = MF7_MISSING_CLOSE;
        ok = CloseHandle(h);
        err = ok ? 0U : GetLastError();
        MF7_Witness.missing_close_success = ok ? 1U : 0U;
        MF7_Witness.missing_close_error = err;
    }
done:
    MF7_Witness.phase = MF7_DONE;
    MF7_WitnessReady();
    return MF7_Witness.first_fault == 0U ? 0 : 1;
}
