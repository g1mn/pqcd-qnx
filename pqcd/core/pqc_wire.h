#ifndef PQC_WIRE_H
#define PQC_WIRE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define PQC_MAGIC           0x31435150U /* "PQC1" in little-endian ASCII */
#define PQC_VERSION         1U

#define PQC_OP_SIGN         1U
#define PQC_OP_VERIFY       2U
#define PQC_OP_GET_PUBKEY   3U
#define PQC_OP_STATS        4U
#define PQC_OP_RESET_STATS  5U
#define PQC_OP_INFO         6U

#define PQC_MAX_MSG_LEN     65536U
#define PQC_MAX_SIG_LEN     4627U
#define PQC_MAX_PK_LEN      2592U
#define PQC_MAX_SLOTS       8U
/* FIPS 204 context string for VERIFY, 0..255 bytes (offset 44, formerly reserved). */
#define PQC_MAX_CTX_LEN     255U

#define PQC_REQ_HEADER_SIZE 48U
#define PQC_RSP_HEADER_SIZE 32U

/* Largest request on the wire: header + msg + sig + pk + ctx (48 + 65536 + 4627 + 2592 + 255). */
#define PQC_MAX_REQ_SIZE    (PQC_REQ_HEADER_SIZE + PQC_MAX_MSG_LEN + PQC_MAX_SIG_LEN + PQC_MAX_PK_LEN + PQC_MAX_CTX_LEN)
/* Largest reply payload: STATS text. Signatures (4627) and public keys (2592) are smaller. */
#define PQC_MAX_OUT_LEN     32768U
#define PQC_MAX_RSP_SIZE    (PQC_RSP_HEADER_SIZE + PQC_MAX_OUT_LEN)

#define PQC_STATUS_OK           0
#define PQC_STATUS_SIG_INVALID  1

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t op;
    uint32_t req_id;
    uint32_t slot;
    uint32_t alg;
    int32_t  client_prio;
    uint32_t msg_len;
    uint32_t sig_len;
    uint32_t pk_len;
    uint64_t t_send_ns;
    uint32_t ctx_len;   /* VERIFY only: context string length, 0..255; must be 0 for other ops */
} pqc_req_header_t;

typedef struct {
    uint32_t magic;
    uint32_t req_id;
    int32_t  status;
    uint32_t out_len;
    uint64_t t_recv_ns;
    uint64_t t_reply_ns;
} pqc_rsp_header_t;

/* Encode/decode request header. Returns 0 on success, negative on error. */
int pqc_encode_req_header(const pqc_req_header_t *hdr, uint8_t *buf, size_t buf_len);
int pqc_decode_req_header(const uint8_t *buf, size_t buf_len, pqc_req_header_t *hdr);

/* Encode/decode response header. Returns 0 on success, negative on error. */
int pqc_encode_rsp_header(const pqc_rsp_header_t *hdr, uint8_t *buf, size_t buf_len);
int pqc_decode_rsp_header(const uint8_t *buf, size_t buf_len, pqc_rsp_header_t *hdr);

/* Validate header fields against protocol constraints. Returns 0 on success, negative on error. */
int pqc_validate_req_header(const pqc_req_header_t *hdr);

#endif /* PQC_WIRE_H */
