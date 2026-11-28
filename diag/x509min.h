#ifndef X509MIN_H
#define X509MIN_H

/*
 * Minimal X.509 v3 DER reader for ML-DSA certificates (docs/PROTOCOL.md 3.1, 3.2).
 * Input is attacker controlled: every length is checked against the bytes left,
 * only definite minimal-length DER is accepted, and nothing is copied.
 * Pointers in x509_cert_t point into the caller's buffer.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* NRC values from docs/PROTOCOL.md section 5 (secondary source). */
#define X509_NRC_TIME_EXPIRED    0x50
#define X509_NRC_INVALID_SIG     0x51
#define X509_NRC_CHAIN_FAIL      0x52
#define X509_NRC_INVALID_TYPE    0x53
#define X509_NRC_INVALID_FORMAT  0x54
#define X509_NRC_INVALID_CONTENT 0x55

typedef struct {
    const uint8_t *raw;
    size_t raw_len;

    /* tbsCertificate TLV (the exact bytes that the issuer signed) */
    const uint8_t *tbs_raw;
    size_t tbs_len;

    /* tbsCertificate.signature AlgorithmIdentifier: OID TLV bytes */
    const uint8_t *tbs_sig_oid;
    size_t tbs_sig_oid_len;
    uint32_t tbs_sig_alg;   /* 44, 65, 87, or 0 when not ML-DSA */
    bool tbs_sig_params;    /* parameters field present */

    /* issuer Name TLV bytes */
    const uint8_t *issuer_raw;
    size_t issuer_len;

    /* validity in UTC epoch seconds */
    int64_t not_before;
    int64_t not_after;

    /* subject Name TLV bytes */
    const uint8_t *subject_raw;
    size_t subject_len;

    /* subjectPublicKeyInfo */
    const uint8_t *spki_oid;
    size_t spki_oid_len;
    uint32_t spki_alg;      /* 44, 65, 87, or 0 */
    bool spki_params;
    const uint8_t *pk_raw;  /* BIT STRING content after the unused-bits byte */
    size_t pk_len;

    /* outer signatureAlgorithm and signatureValue */
    const uint8_t *outer_sig_oid;
    size_t outer_sig_oid_len;
    uint32_t outer_sig_alg; /* 44, 65, 87, or 0 */
    bool outer_sig_params;
    const uint8_t *sig_raw;
    size_t sig_len;
} x509_cert_t;

/* Step 1 only: DER structure. Returns 0 or X509_NRC_INVALID_FORMAT (0x54).
 * Unknown algorithm OIDs are recorded (alg 0), not rejected, so that the
 * checks below run in the documented order. */
int x509_parse_cert(const uint8_t *der, size_t der_len, x509_cert_t *cert);

/* Steps 2 and 3: returns 0, X509_NRC_INVALID_TYPE (0x53) when the outer
 * signatureAlgorithm or the SPKI algorithm is not ML-DSA-44/65/87 or carries
 * parameters, or X509_NRC_INVALID_CONTENT (0x55) when the inner signature
 * algorithm differs from the outer one or the public key length does not
 * match the SPKI algorithm. */
int x509_check_algorithms(const x509_cert_t *cert);

/* Steps 4 and 5: issuer bytes equal CA subject bytes (0x52), validity (0x50).
 * Returns 0 or the NRC. */
int x509_verify_cert_fields(const x509_cert_t *cert, const x509_cert_t *ca_cert,
                            int64_t now_epoch, bool skip_time_check);

/* Steps 1 to 5 in order. Step 6 (CA signature) needs the PQC service and is
 * done by the caller. */
int x509_check_cert(const uint8_t *der, size_t der_len, const x509_cert_t *ca_cert,
                    int64_t now_epoch, bool skip_time_check, x509_cert_t *out);

/* ML-DSA sizes (FIPS 204, same values as liboqs 0.16.0 sig_ml_dsa.h). */
size_t x509_mldsa_pk_len(uint32_t alg);
size_t x509_mldsa_sig_len(uint32_t alg);

#endif /* X509MIN_H */
