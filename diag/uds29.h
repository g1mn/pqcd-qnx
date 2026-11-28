#ifndef UDS29_H
#define UDS29_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "x509min.h"
#include "pqc_backend.h"
#include "pqc_wire.h"

/* UDS Service Identifiers */
#define UDS_SID_TESTER_PRESENT      0x3E
#define UDS_SID_READ_DID            0x22
#define UDS_SID_WRITE_DID           0x2E
#define UDS_SID_AUTHENTICATION      0x29
#define UDS_SID_NEGATIVE_RESPONSE   0x7F

/* Negative Response Codes */
#define UDS_NRC_GENERAL_REJECT      0x10
#define UDS_NRC_SERVICE_NOT_SUPPORTED 0x11
#define UDS_NRC_SUBFUNCTION_NOT_SUPPORTED 0x12
#define UDS_NRC_INCORRECT_LENGTH    0x13
#define UDS_NRC_CONDITIONS_NOT_CORRECT 0x22
#define UDS_NRC_REQUEST_SEQUENCE_ERROR 0x24
#define UDS_NRC_REQUEST_OUT_OF_RANGE 0x31
#define UDS_NRC_AUTH_REQUIRED       0x34
#define UDS_NRC_CERT_TIME_EXPIRED   0x50
#define UDS_NRC_CERT_INVALID_SIG    0x51
#define UDS_NRC_CERT_INVALID_CHAIN  0x52
#define UDS_NRC_CERT_INVALID_TYPE   0x53
#define UDS_NRC_CERT_INVALID_FORMAT 0x54
#define UDS_NRC_CERT_INVALID_CONTENT 0x55
#define UDS_NRC_OWNERSHIP_FAILED    0x58
#define UDS_NRC_CHALLENGE_FAILED    0x59
#define UDS_NRC_RESPONSE_PENDING    0x78

typedef enum {
    UDS_STATE_IDLE = 0,
    UDS_STATE_CERT_VERIFIED = 1,
    UDS_STATE_AUTHENTICATED = 2
} uds_auth_state_t;

typedef struct {
    uds_auth_state_t state;
    uint8_t  server_challenge[32];
    uint8_t  client_pk[2592];
    size_t   client_pk_len;
    uint32_t client_pk_alg;
    uint8_t  did_f1a0_val;
} uds_session_t;

typedef struct {
    pqc_backend_t *backend;
    uint32_t ecu_key_slot;
    const uint8_t *ca_cert_der;
    size_t ca_cert_len;
    x509_cert_t ca_cert;
    bool has_ca;
    const uint8_t *ecu_cert_der;
    size_t ecu_cert_len;
    bool skip_time_check;
} uds_config_t;

void uds_session_init(uds_session_t *sess);

/* Back to IDLE, forget the challenge and the tester public key. */
void uds_session_reset_auth(uds_session_t *sess);

/* Formulate negative response PDU */
size_t uds_build_negative_response(uint8_t sid, uint8_t nrc, uint8_t *rsp_buf, size_t rsp_max);

/* Process single UDS request PDU. Returns 0 on completion. */
int uds_process_request(uds_session_t *sess,
                        const uds_config_t *cfg,
                        const uint8_t *req_pdu, size_t req_len,
                        uint8_t *rsp_pdu, size_t rsp_max, size_t *rsp_len);

#endif /* UDS29_H */
