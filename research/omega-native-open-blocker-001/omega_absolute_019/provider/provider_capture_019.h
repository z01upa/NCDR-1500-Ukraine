#ifndef PROVIDER_CAPTURE_019_H
#define PROVIDER_CAPTURE_019_H
#include "provider_stream_018.h"

/* Read-only application's observations, not kernel or mount evidence. */
#define P19_FRAME_MAGIC 0x39314650U
#define P19_INVALID_HANDLE 0xffffffffU
#define P19_ATTRIBUTES 1U
#define P19_OPEN 2U
#define P19_SIZE 4U
#define P19_READ 8U
#define P19_CLOSE 16U
#define P19_ROM_ATTRIBUTE 0x40U
#define P19_ROMMODULE_ATTRIBUTE 0x2000U
#define P19_DIRECTORY_ATTRIBUTE 0x10U
#define P19_MAX_CALLS 24000U
#define P19_CAPTURED_READS 3U
#define P19_ERROR_FILE_NOT_FOUND 2U
#define P19_ERROR_PATH_NOT_FOUND 3U

/* This fixed-width handle is an application-level token, never a kernel
 * pointer or evidence of the API provider. The ordinary WinCE adapter alone
 * converts actual SDK HANDLEs. Tests use an explicitly synthetic adapter. */
struct p19_api {
    int (*attributes)(void *,p18_u32,p18_u32 *,p18_u32 *);
    int (*open)(void *,p18_u32,p18_u32 *,p18_u32 *);
    int (*size)(void *,p18_u32,p18_u32 *,p18_u32 *,p18_u32 *);
    int (*read)(void *,p18_u32,unsigned char *,p18_u32,p18_u32 *,p18_u32 *);
    int (*close)(void *,p18_u32,p18_u32 *);
};
struct p19_event {
    p18_u32 requested, returned, success, error;
};
struct p19_row {
    struct p18_record stream;
    p18_u32 attributes, size_hi, attempted, succeeded;
    p18_u32 attr_error, open_error, size_error, close_error;
    struct p19_event events[P19_CAPTURED_READS];
};
struct p19_frame {
    p18_u32 magic, bytes, nonce_hi, nonce_lo, optical, count;
    p18_u32 missing_attempted, missing_error, missing_unexpected_handle;
    p18_u32 missing_close_error, done, all_complete;
    struct p19_row row[P18_RECORDS];
};
typedef char p19_frame_has_expected_wire_size[(sizeof(struct p19_frame)==4548) ? 1 : -1];

int p19_capture(const struct p19_api *,void *,p18_u32,p18_u32,
                 const p18_u32 *,p18_u32,unsigned char *,struct p19_frame *);
#endif
