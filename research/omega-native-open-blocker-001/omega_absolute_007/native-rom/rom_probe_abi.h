/* Fixed, little-endian observation layout. No system or firmware structures. */
#ifndef MF7_ROM_PROBE_ABI_H
#define MF7_ROM_PROBE_ABI_H

#include <stddef.h>

#ifdef _WIN32_WCE
typedef DWORD mf7_u32; /* guest includes windows.h first */
#else
typedef unsigned int mf7_u32; /* host layout control checks width below */
#endif

#define MF7_MAGIC 0x37304d4fU     /* "OM07" on little-endian SH-4 */
#define MF7_VERSION 1U
#define MF7_UNSET 0xffffffffU
#define MF7_SIZE 352U
#define MF7_FILE_SIZE 6663U
#define MF7_READ_SIZE 64U
#define MF7_SAMPLE_COUNT 3U
#define MF7_FILL 0xa5U

enum mf7_phase {
    MF7_INIT = 1,
    MF7_ATTRIBUTES = 2,
    MF7_OPEN = 3,
    MF7_FILE_SIZE_PHASE = 4,
    MF7_SEEK_HEAD = 5,
    MF7_READ_HEAD = 6,
    MF7_SEEK_TAIL = 7,
    MF7_READ_TAIL = 8,
    MF7_SEEK_EOF = 9,
    MF7_READ_EOF = 10,
    MF7_CLOSE = 11,
    MF7_MISSING = 12,
    MF7_MISSING_CLOSE = 13,
    MF7_DONE = 14
};

typedef struct mf7_sample {
    mf7_u32 offset, requested;
    mf7_u32 seek_return, seek_error;
    mf7_u32 read_success, read_count, read_error;
    unsigned char payload[MF7_READ_SIZE];
} mf7_sample;

typedef struct mf7_witness {
    mf7_u32 magic, version, frame_size;
    mf7_u32 nonce_hi, nonce_lo;
    mf7_u32 phase, first_fault;
    mf7_u32 attributes, attributes_error;
    mf7_u32 handle, open_error;
    mf7_u32 file_size, size_error;
    mf7_u32 close_success, close_error;
    mf7_u32 missing_handle, missing_error;
    mf7_u32 missing_close_success, missing_close_error;
    mf7_sample samples[MF7_SAMPLE_COUNT];
} mf7_witness;

typedef char mf7_word_has_4[(sizeof(mf7_u32) == 4) ? 1 : -1];
typedef char mf7_sample_has_92[(sizeof(mf7_sample) == 92) ? 1 : -1];
typedef char mf7_samples_at_76[(offsetof(mf7_witness, samples) == 76) ? 1 : -1];
typedef char mf7_frame_has_352[(sizeof(mf7_witness) == MF7_SIZE) ? 1 : -1];

#endif
