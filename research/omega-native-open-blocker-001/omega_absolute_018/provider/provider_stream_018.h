#ifndef PROVIDER_STREAM_018_H
#define PROVIDER_STREAM_018_H
/* Independent, bounded sequential read contract. Not an OEM adapter. */
typedef unsigned int p18_u32;
typedef char p18_uint_is_32_bits[(sizeof(p18_u32) == 4) ? 1 : -1];
#define P18_BLOCK 8192U
#define P18_ROM_LENGTH 6663U
#define P18_ROM_FIRST 64U
#define P18_RECORDS 25U
#define P18_FRAME_MAGIC 0x38314650U
#define P18_MAX_LENGTH 0x7fffffffU
enum p18_status { P18_UNUSED, P18_COMPLETE, P18_IO_ERROR, P18_BAD_LENGTH,
                  P18_EARLY_EOF, P18_EXTRA_BYTE, P18_PROTOCOL,
                  P18_ATTRIBUTES, P18_OPEN_ERROR, P18_CLOSE_ERROR };
typedef int (*p18_read)(void *, unsigned char *, p18_u32, p18_u32 *, p18_u32 *);
struct p18_record {
    p18_u32 generation, handle, declared, consumed, reads, first, eof, status, error;
    unsigned char prefix[32], digest[32];
};
struct p18_frame {
    p18_u32 magic, bytes, nonce_hi, nonce_lo, optical, count;
    p18_u32 missing_error, missing_pass, done, all_complete;
    struct p18_record object[P18_RECORDS];
};
typedef char p18_frame_size[(sizeof(struct p18_frame) == 2540) ? 1 : -1];
/* exact_first > 0 requires that quantity from the first ordinary read.
 * ROM mode additionally requires 6599 from the second read, with no seek. */
int p18_stream(p18_read, void *, p18_u32 declared, p18_u32 expected,
               p18_u32 exact_first, unsigned char buffer[P18_BLOCK],
               struct p18_record *);
#endif
