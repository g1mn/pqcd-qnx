#ifndef PQC_DEVCTL_H
#define PQC_DEVCTL_H

/* Not compiled with qcc yet (needs QNX SDP 8.0). QNX names checked 2026-11-12 against the public QNX 8.0
 * docs (docs/qnx-api-doccheck-2026-11-12.json). */

#include <stdint.h>
#include "pqc_wire.h"

/*
 * devctl() request on /dev/pqc/ctl. The data buffer holds one request in the
 * docs/PROTOCOL.md section 6 format and receives the response in place.
 * The size given to devctl() must be at least max(request size, 32 + expected
 * output), for example 32 + 3309 for an ML-DSA-65 signature, because the
 * reply is copied back into the same buffer and is cut at that size.
 *
 * The size encoded inside the dcmd value has 14 bits, so it names only the
 * fixed header; the real length is the devctl() size argument.
 */
typedef struct {
    uint8_t header[PQC_REQ_HEADER_SIZE];
} pqc_devctl_hdr_t;

/* Largest devctl() buffer pqcd accepts. */
#define PQC_DEVCTL_MAX_SIZE PQC_MAX_REQ_SIZE

#ifdef __QNX__
/* DOC: devctl(): <devctl.h>; __DIOTF(class, cmd, data) "Pass some information to the device, and get some from
 * it"; _DCMD_MISC "Miscellaneous commands"; the data type must be under 16 KB (32 bytes here). The documented
 * _DCMD_MISC commands are DCMD_MISC_MQGETATTR/MQSETATTR (mqueue); 0x51 is chosen here and only pqcd receives
 * it. pqcd calls iofunc_devctl_default() first, which handles the DCMD_ALL_* class only. */
#include <devctl.h>
#define DCMD_PQC_REQUEST __DIOTF(_DCMD_MISC, 0x51, pqc_devctl_hdr_t)
#else
/* Placeholder so non-QNX builds compile; never sent anywhere. */
#define DCMD_PQC_REQUEST 0x51
#endif

#endif /* PQC_DEVCTL_H */
