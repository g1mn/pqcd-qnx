/*
 * UDS style request handling for the demo (docs/PROTOCOL.md sections 2 to 5).
 * Service 0x29 layouts, return values and NRC numbers follow secondary sources;
 * the ISO 14229-1:2020 text has not been checked. Plain TCP framing, not DoIP,
 * not a real ECU. Every crypto operation goes through the pqc_backend API: this
 * file never sees a private key.
 */

#include "uds29.h"
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>

static inline uint16_t get_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline void put_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

void uds_session_init(uds_session_t *sess) {
    if (sess) {
        memset(sess, 0, sizeof(*sess));
        sess->state = UDS_STATE_IDLE;
        sess->did_f1a0_val = 0x00;
    }
}

void uds_session_reset_auth(uds_session_t *sess) {
    if (sess) {
        sess->state = UDS_STATE_IDLE;
        memset(sess->server_challenge, 0, sizeof(sess->server_challenge));
        memset(sess->client_pk, 0, sizeof(sess->client_pk));
        sess->client_pk_len = 0;
        sess->client_pk_alg = 0;
    }
}

size_t uds_build_negative_response(uint8_t sid, uint8_t nrc, uint8_t *rsp_buf, size_t rsp_max) {
    if (!rsp_buf || rsp_max < 3) return 0;
    rsp_buf[0] = UDS_SID_NEGATIVE_RESPONSE; /* 0x7F */
    rsp_buf[1] = sid;
    rsp_buf[2] = nrc;
    return 3;
}

static int read_random_bytes(uint8_t *buf, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t total = 0;
    while (total < len) {
        ssize_t n = read(fd, buf + total, len - total);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        total += (size_t)n;
    }
    close(fd);
    return 0;
}

int uds_process_request(uds_session_t *sess,
                        const uds_config_t *cfg,
                        const uint8_t *req, size_t req_len,
                        uint8_t *rsp, size_t rsp_max, size_t *rsp_len) {
    if (!sess || !cfg || !req || !rsp || !rsp_len || req_len == 0) {
        return -EINVAL;
    }

    uint8_t sid = req[0];

    /* TesterPresent (0x3E) */
    if (sid == UDS_SID_TESTER_PRESENT) {
        if (req_len != 2) {
            *rsp_len = uds_build_negative_response(sid, UDS_NRC_INCORRECT_LENGTH, rsp, rsp_max);
            return 0;
        }
        if (req[1] != 0x00) {
            *rsp_len = uds_build_negative_response(sid, UDS_NRC_SUBFUNCTION_NOT_SUPPORTED, rsp, rsp_max);
            return 0;
        }
        if (rsp_max < 2) return -ENOSPC;
        rsp[0] = 0x7E;
        rsp[1] = 0x00;
        *rsp_len = 2;
        return 0;
    }

    /* ReadDataByIdentifier (0x22) */
    if (sid == UDS_SID_READ_DID) {
        if (req_len != 3) {
            *rsp_len = uds_build_negative_response(sid, UDS_NRC_INCORRECT_LENGTH, rsp, rsp_max);
            return 0;
        }
        uint16_t did = get_u16_be(req + 1);
        if (did != 0xF1A0) {
            *rsp_len = uds_build_negative_response(sid, UDS_NRC_REQUEST_OUT_OF_RANGE, rsp, rsp_max);
            return 0;
        }
        if (rsp_max < 4) return -ENOSPC;
        rsp[0] = 0x62;
        rsp[1] = 0xF1;
        rsp[2] = 0xA0;
        rsp[3] = sess->did_f1a0_val;
        *rsp_len = 4;
        return 0;
    }

    /* WriteDataByIdentifier (0x2E) */
    if (sid == UDS_SID_WRITE_DID) {
        if (req_len != 4) {
            *rsp_len = uds_build_negative_response(sid, UDS_NRC_INCORRECT_LENGTH, rsp, rsp_max);
            return 0;
        }
        uint16_t did = get_u16_be(req + 1);
        if (did != 0xF1A0) {
            *rsp_len = uds_build_negative_response(sid, UDS_NRC_REQUEST_OUT_OF_RANGE, rsp, rsp_max);
            return 0;
        }
        if (sess->state != UDS_STATE_AUTHENTICATED) {
            *rsp_len = uds_build_negative_response(sid, UDS_NRC_AUTH_REQUIRED, rsp, rsp_max);
            return 0;
        }
        sess->did_f1a0_val = req[3];
        if (rsp_max < 3) return -ENOSPC;
        rsp[0] = 0x6E;
        rsp[1] = 0xF1;
        rsp[2] = 0xA0;
        *rsp_len = 3;
        return 0;
    }

    /* Authentication (0x29) */
    if (sid == UDS_SID_AUTHENTICATION) {
        if (req_len < 2) {
            *rsp_len = uds_build_negative_response(sid, UDS_NRC_INCORRECT_LENGTH, rsp, rsp_max);
            return 0;
        }

        uint8_t raw_subfn = req[1];
        if (raw_subfn & 0x80U) {
            /* suppressPosRspMsgIndicationBit not supported */
            *rsp_len = uds_build_negative_response(sid, UDS_NRC_SUBFUNCTION_NOT_SUPPORTED, rsp, rsp_max);
            return 0;
        }
        uint8_t subfn = raw_subfn & 0x7FU;

        if (subfn == 0x08) {
            /* authenticationConfiguration */
            if (req_len != 2) {
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_INCORRECT_LENGTH, rsp, rsp_max);
                return 0;
            }
            if (rsp_max < 3) return -ENOSPC;
            rsp[0] = 0x69;
            rsp[1] = 0x08;
            rsp[2] = 0x02; /* APCE */
            *rsp_len = 3;
            return 0;
        }

        if (subfn == 0x00) {
            /* deAuthenticate */
            if (req_len != 2) {
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_INCORRECT_LENGTH, rsp, rsp_max);
                return 0;
            }
            uds_session_reset_auth(sess);
            if (rsp_max < 3) return -ENOSPC;
            rsp[0] = 0x69;
            rsp[1] = 0x00;
            rsp[2] = 0x10; /* deAuthentication successful */
            *rsp_len = 3;
            return 0;
        }

        if (subfn == 0x01 || subfn == 0x02) {
            /* verifyCertificateUnidirectional or verifyCertificateBidirectional */
            if (req_len < 7) {
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_INCORRECT_LENGTH, rsp, rsp_max);
                return 0;
            }

            /* Length checks (0x13) come before value checks (0x31). */
            uint8_t comm_cfg = req[2];
            uint16_t len_cert = get_u16_be(req + 3);
            if (req_len < 5 + (size_t)len_cert + 2) {
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_INCORRECT_LENGTH, rsp, rsp_max);
                return 0;
            }

            const uint8_t *cert_bytes = req + 5;
            size_t off = 5 + (size_t)len_cert;
            uint16_t len_chall = get_u16_be(req + off);
            off += 2;

            if (req_len != off + (size_t)len_chall) {
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_INCORRECT_LENGTH, rsp, rsp_max);
                return 0;
            }

            if (comm_cfg != 0x00) {
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_REQUEST_OUT_OF_RANGE, rsp, rsp_max);
                return 0;
            }
            if (subfn == 0x01 && len_chall > 255) {
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_REQUEST_OUT_OF_RANGE, rsp, rsp_max);
                return 0;
            }
            if (subfn == 0x02 && (len_chall < 16 || len_chall > 255)) {
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_REQUEST_OUT_OF_RANGE, rsp, rsp_max);
                return 0;
            }

            const uint8_t *client_chall = req + off;

            /* A new certificate exchange always starts from IDLE: a failed
             * attempt must not leave an earlier authentication in place. */
            uds_session_reset_auth(sess);

            /* CA certificate must be configured */
            if (!cfg->has_ca) {
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_CONDITIONS_NOT_CORRECT, rsp, rsp_max);
                return 0;
            }
            /* The bidirectional flow sends the ECU certificate back. */
            if (subfn == 0x02 && (!cfg->ecu_cert_der || cfg->ecu_cert_len == 0 || cfg->ecu_cert_len > 0xFFFFU)) {
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_CONDITIONS_NOT_CORRECT, rsp, rsp_max);
                return 0;
            }

            /* Steps 1 to 5 in the documented order: format 0x54, type 0x53,
             * content 0x55, chain 0x52, time 0x50. */
            x509_cert_t client_cert;
            time_t now = time(NULL);
            int nrc = x509_check_cert(cert_bytes, len_cert, &cfg->ca_cert,
                                      (int64_t)now, cfg->skip_time_check, &client_cert);
            if (nrc != 0) {
                *rsp_len = uds_build_negative_response(sid, (uint8_t)nrc, rsp, rsp_max);
                return 0;
            }

            /* Step 6: CA signature over tbsCertificate, through the PQC service.
             * A certificate signed with another parameter set than the CA key,
             * or a signature of the wrong length, can not verify: 0x51. */
            if (client_cert.outer_sig_alg != cfg->ca_cert.spki_alg ||
                client_cert.sig_len != x509_mldsa_sig_len(cfg->ca_cert.spki_alg)) {
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_CERT_INVALID_SIG, rsp, rsp_max);
                return 0;
            }
            int vrc = pqc_backend_verify(cfg->backend, cfg->ca_cert.spki_alg,
                                         client_cert.tbs_raw, client_cert.tbs_len,
                                         client_cert.sig_raw, client_cert.sig_len,
                                         cfg->ca_cert.pk_raw, cfg->ca_cert.pk_len);
            if (vrc != 0) {
                uint8_t err_nrc = (vrc == 1) ? UDS_NRC_CERT_INVALID_SIG : UDS_NRC_GENERAL_REJECT;
                *rsp_len = uds_build_negative_response(sid, err_nrc, rsp, rsp_max);
                return 0;
            }

            /* Generate server challenge */
            if (read_random_bytes(sess->server_challenge, 32) != 0) {
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_CHALLENGE_FAILED, rsp, rsp_max);
                return 0;
            }

            /* Keep the tester public key for 0x03. Its length was checked
             * against the SPKI algorithm in x509_check_algorithms; check the
             * buffer again here because this copy is the overflow point. */
            if (client_cert.pk_len > sizeof(sess->client_pk)) {
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_CERT_INVALID_CONTENT, rsp, rsp_max);
                return 0;
            }
            memcpy(sess->client_pk, client_cert.pk_raw, client_cert.pk_len);
            sess->client_pk_len = client_cert.pk_len;
            sess->client_pk_alg = client_cert.spki_alg;
            sess->state = UDS_STATE_CERT_VERIFIED;

            if (subfn == 0x01) {
                /* Response: 69 01 11 | 00 20 | challengeServer(32) | 00 00 */
                if (rsp_max < 39) return -ENOSPC;
                rsp[0] = 0x69;
                rsp[1] = 0x01;
                rsp[2] = 0x11;
                put_u16_be(rsp + 3, 32);
                memcpy(rsp + 5, sess->server_challenge, 32);
                put_u16_be(rsp + 37, 0);
                *rsp_len = 39;
                return 0;
            } else {
                /* subfn 0x02: Sign ECU proof of ownership */
                /* Data to sign: "UDS29-APCE-POWN-SERVER" || challengeClient */
                const char *prefix = "UDS29-APCE-POWN-SERVER";
                size_t prefix_len = strlen(prefix);
                size_t pown_data_len = prefix_len + (size_t)len_chall;
                uint8_t pown_data[512];
                if (pown_data_len > sizeof(pown_data)) {
                    *rsp_len = uds_build_negative_response(sid, UDS_NRC_GENERAL_REJECT, rsp, rsp_max);
                    return 0;
                }
                memcpy(pown_data, prefix, prefix_len);
                memcpy(pown_data + prefix_len, client_chall, len_chall);

                uint8_t ecu_sig[PQC_MAX_SIG_LEN];
                size_t ecu_sig_len = sizeof(ecu_sig);
                int src = pqc_backend_sign(cfg->backend, cfg->ecu_key_slot,
                                           pown_data, pown_data_len,
                                           ecu_sig, &ecu_sig_len);
                if (src != 0) {
                    uds_session_reset_auth(sess);
                    *rsp_len = uds_build_negative_response(sid, UDS_NRC_GENERAL_REJECT, rsp, rsp_max);
                    return 0;
                }

                size_t ecu_cert_sz = cfg->ecu_cert_len;
                size_t total_rsp = 3 + 2 + 32 + 2 + ecu_cert_sz + 2 + ecu_sig_len + 2;
                if (rsp_max < total_rsp) {
                    uds_session_reset_auth(sess);
                    *rsp_len = uds_build_negative_response(sid, UDS_NRC_GENERAL_REJECT, rsp, rsp_max);
                    return 0;
                }

                rsp[0] = 0x69;
                rsp[1] = 0x02;
                rsp[2] = 0x11;
                size_t out_off = 3;

                put_u16_be(rsp + out_off, 32);
                out_off += 2;
                memcpy(rsp + out_off, sess->server_challenge, 32);
                out_off += 32;

                put_u16_be(rsp + out_off, (uint16_t)ecu_cert_sz);
                out_off += 2;
                if (ecu_cert_sz > 0 && cfg->ecu_cert_der) {
                    memcpy(rsp + out_off, cfg->ecu_cert_der, ecu_cert_sz);
                }
                out_off += ecu_cert_sz;

                put_u16_be(rsp + out_off, (uint16_t)ecu_sig_len);
                out_off += 2;
                memcpy(rsp + out_off, ecu_sig, ecu_sig_len);
                out_off += ecu_sig_len;

                put_u16_be(rsp + out_off, 0); /* lenEphemeralPublicKeyServer */
                out_off += 2;

                *rsp_len = out_off;
                return 0;
            }
        }

        if (subfn == 0x03) {
            /* proofOfOwnership: 29 03 | lenProof(2) | proof | lenEphemeral(2=0000) */
            if (req_len < 6) {
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_INCORRECT_LENGTH, rsp, rsp_max);
                return 0;
            }
            uint16_t len_proof = get_u16_be(req + 2);
            if (req_len != 4 + (size_t)len_proof + 2) {
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_INCORRECT_LENGTH, rsp, rsp_max);
                return 0;
            }
            /* Order: length 0x13, sequence 0x24, value 0x31. */
            if (sess->state != UDS_STATE_CERT_VERIFIED) {
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_REQUEST_SEQUENCE_ERROR, rsp, rsp_max);
                return 0;
            }
            uint16_t len_ephemeral = get_u16_be(req + 4 + len_proof);
            if (len_ephemeral != 0x0000) {
                uds_session_reset_auth(sess);
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_REQUEST_OUT_OF_RANGE, rsp, rsp_max);
                return 0;
            }

            const uint8_t *proof_client = req + 4;

            /* A proof of the wrong length can not be valid: 0x58, same as a bad proof. */
            if (len_proof != x509_mldsa_sig_len(sess->client_pk_alg)) {
                uds_session_reset_auth(sess);
                *rsp_len = uds_build_negative_response(sid, UDS_NRC_OWNERSHIP_FAILED, rsp, rsp_max);
                return 0;
            }

            /* Data to verify: "UDS29-APCE-POWN-CLIENT" || challengeServer */
            const char *prefix = "UDS29-APCE-POWN-CLIENT";
            size_t prefix_len = strlen(prefix);
            uint8_t pown_data[128];
            size_t pown_data_len = prefix_len + 32;
            memcpy(pown_data, prefix, prefix_len);
            memcpy(pown_data + prefix_len, sess->server_challenge, 32);

            int vrc = pqc_backend_verify(cfg->backend, sess->client_pk_alg,
                                         pown_data, pown_data_len,
                                         proof_client, len_proof,
                                         sess->client_pk, sess->client_pk_len);
            if (vrc != 0) {
                uds_session_reset_auth(sess);
                uint8_t err_nrc = (vrc == 1) ? UDS_NRC_OWNERSHIP_FAILED : UDS_NRC_GENERAL_REJECT;
                *rsp_len = uds_build_negative_response(sid, err_nrc, rsp, rsp_max);
                return 0;
            }

            /* The challenge is single use. */
            memset(sess->server_challenge, 0, sizeof(sess->server_challenge));
            sess->state = UDS_STATE_AUTHENTICATED;

            /* Positive response: 69 03 | 0x12 | 00 00 */
            if (rsp_max < 5) return -ENOSPC;
            rsp[0] = 0x69;
            rsp[1] = 0x03;
            rsp[2] = 0x12; /* ownership verified, authentication complete */
            put_u16_be(rsp + 3, 0); /* lenSessionKeyInfo */
            *rsp_len = 5;
            return 0;
        }

        *rsp_len = uds_build_negative_response(sid, UDS_NRC_SUBFUNCTION_NOT_SUPPORTED, rsp, rsp_max);
        return 0;
    }

    /* Unsupported Service */
    *rsp_len = uds_build_negative_response(sid, UDS_NRC_SERVICE_NOT_SUPPORTED, rsp, rsp_max);
    return 0;
}
