#ifndef PQC_EXEC_H
#define PQC_EXEC_H

#include <stdint.h>
#include <stddef.h>
#include "pqc_wire.h"

int pqc_core_execute(const pqc_req_header_t *req,
                     const uint8_t *payload, size_t payload_len,
                     int client_prio, uint64_t t_recv_ns,
                     const char *backend_name, int threads, const char *prio_mode,
                     uint8_t *out_rsp_buf, size_t out_rsp_buf_max,
                     size_t *out_rsp_len);

#endif /* PQC_EXEC_H */
