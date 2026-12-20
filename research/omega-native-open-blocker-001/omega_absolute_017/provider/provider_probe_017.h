/* OMEGA 017: byte ABI of a read-only ordinary client, not an OEM service ABI. */
#ifndef PROV17_CAPTURE_H
#define PROV17_CAPTURE_H

typedef unsigned int p17_u32;
typedef char p17_u32_width[(sizeof(p17_u32) == 4) ? 1 : -1];

#define P17_MAGIC       0x37314650U /* PF17 on little endian */
#define P17_VERSION     1U
#define P17_EVENT_MAX   96U
#define P17_DATA_MAX    16384U
#define P17_UNSET       0xffffffffU
#define P17_ROM_SIZE    6663U
#define P17_READ_HEAD   64U
#define P17_READ_REST   (P17_ROM_SIZE - P17_READ_HEAD)

enum p17_operation { P17_ATTR = 1, P17_OPEN, P17_SIZE, P17_SEEK, P17_READ, P17_CLOSE, P17_MISSING };
enum p17_resource { P17_ROM = 1, P17_MP0, P17_FEA, P17_PDX, P17_CTY, P17_RD };

typedef struct {
    p17_u32 op, role, generation, handle;
    p17_u32 offset, requested, returned, error;
    p17_u32 payload_offset, reserved;
} p17_event;

typedef struct {
    p17_u32 magic, version, frame_size, done;
    p17_u32 optical_requested, first_failure, nonce_hi, nonce_lo;
    p17_u32 pid, tid, count, used;
    p17_event event[P17_EVENT_MAX];
    unsigned char data[P17_DATA_MAX];
} p17_trace;

typedef char p17_event_width[(sizeof(p17_event) == 40) ? 1 : -1];
typedef char p17_frame_width[(sizeof(p17_trace) == 20272) ? 1 : -1];

#endif
