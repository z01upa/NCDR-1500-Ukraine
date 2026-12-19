/* Host ABI-only control. Does not link, wrap or mock Windows file APIs. */
#include <stdio.h>
#include "rom_probe_abi.h"

int main(void)
{
    return printf(
        "{\"bytes\":%u,\"sample_bytes\":%u,\"samples_at\":%u,\"sample_payload_at\":%u,"
        "\"phase_at\":%u,\"first_fault_at\":%u}\n",
        (unsigned int)sizeof(mf7_witness), (unsigned int)sizeof(mf7_sample),
        (unsigned int)offsetof(mf7_witness, samples), (unsigned int)offsetof(mf7_sample, payload),
        (unsigned int)offsetof(mf7_witness, phase), (unsigned int)offsetof(mf7_witness, first_fault)) < 0;
}
