/* Compiler checks the observer's public application capture ABI, not WinCE. */
#include <stddef.h>
#include <stdio.h>
#include "provider_probe_017.h"

int main(void)
{
    printf("{\"frame_bytes\":%lu,\"row_bytes\":%lu,\"row_offset\":%lu,\"payload_offset\":%lu}\n",
           (unsigned long)sizeof(p17_trace), (unsigned long)sizeof(p17_event),
           (unsigned long)offsetof(p17_trace, event), (unsigned long)offsetof(p17_trace, data));
    return 0;
}
