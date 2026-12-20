#ifndef PROVIDER_ROM_CAPTURE_021_H
#define PROVIDER_ROM_CAPTURE_021_H

#include "provider_capture_019.h"

#define P21_ROM_MAGIC 0x31324650U
#define P21_ROM_COPIES 2U
#define P21_CAPSULE_BYTES 17892U

/* PRIVATE application observation, not OEM provenance. The fixed 019
 * lifecycle is embedded unchanged. Payloads are present only on success. */
struct p21_capsule {
    p18_u32 magic, bytes, retained, reserved;
    struct p19_frame lifecycle;
    unsigned char rom[P21_ROM_COPIES][P18_ROM_LENGTH];
    unsigned char padding[2];
};
typedef char p21_capsule_size[(sizeof(struct p21_capsule)==P21_CAPSULE_BYTES) ? 1 : -1];

int p21_capture_rom(const struct p19_api *, void *, p18_u32, p18_u32,
                    unsigned char [P18_BLOCK], struct p21_capsule *);
void p21_clear(volatile unsigned char *, p18_u32);
#endif
