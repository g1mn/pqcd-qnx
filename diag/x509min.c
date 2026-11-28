#include "x509min.h"
#include <string.h>
#include <limits.h>

/* DER encodings of id-ml-dsa-44/65/87 (2.16.840.1.101.3.4.3.17/18/19), tag and length included. */
static const uint8_t OID_ML_DSA_44[] = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11 };
static const uint8_t OID_ML_DSA_65[] = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };
static const uint8_t OID_ML_DSA_87[] = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13 };

size_t x509_mldsa_pk_len(uint32_t alg) {
    switch (alg) {
        case 44: return 1312;
        case 65: return 1952;
        case 87: return 2592;
        default: return 0;
    }
}

size_t x509_mldsa_sig_len(uint32_t alg) {
    switch (alg) {
        case 44: return 2420;
        case 65: return 3309;
        case 87: return 4627;
        default: return 0;
    }
}

static uint32_t identify_ml_dsa_oid(const uint8_t *oid_tlv, size_t oid_tlv_len) {
    if (oid_tlv_len == sizeof(OID_ML_DSA_44) && memcmp(oid_tlv, OID_ML_DSA_44, oid_tlv_len) == 0) return 44;
    if (oid_tlv_len == sizeof(OID_ML_DSA_65) && memcmp(oid_tlv, OID_ML_DSA_65, oid_tlv_len) == 0) return 65;
    if (oid_tlv_len == sizeof(OID_ML_DSA_87) && memcmp(oid_tlv, OID_ML_DSA_87, oid_tlv_len) == 0) return 87;
    return 0;
}

/*
 * Read one DER TLV at p with rem bytes available.
 * expected_tag 0xFF accepts any single-byte tag (high tag numbers are refused).
 * Only definite, minimal lengths of at most 4 length bytes are accepted.
 * On success returns 0 and sets the value pointer, value length and total TLV length.
 */
static int der_tlv(const uint8_t *p, size_t rem, uint8_t expected_tag,
                   const uint8_t **val, size_t *val_len, size_t *tlv_len) {
    if (!p || rem < 2 || rem > (size_t)INT_MAX) {
        return -1;
    }
    if ((p[0] & 0x1FU) == 0x1FU) {
        return -1; /* high tag number form is not used in certificates we accept */
    }
    if (expected_tag != 0xFF && p[0] != expected_tag) {
        return -1;
    }
    size_t off = 1;
    size_t len = 0;
    uint8_t first = p[off++];
    if ((first & 0x80U) == 0) {
        len = first;
    } else {
        size_t nbytes = first & 0x7FU;
        if (nbytes == 0 || nbytes > 4) {
            return -1; /* indefinite length or more than 4 length bytes */
        }
        if (nbytes > rem - off) {
            return -1;
        }
        if (p[off] == 0x00) {
            return -1; /* leading zero: not minimal */
        }
        for (size_t i = 0; i < nbytes; i++) {
            len = (len << 8) | p[off++];
        }
        if (len < 0x80) {
            return -1; /* long form for a short length: not minimal */
        }
    }
    if (len > rem - off) {
        return -1;
    }
    *val = p + off;
    *val_len = len;
    *tlv_len = off + len;
    return 0;
}

/* AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters ANY OPTIONAL } */
static int parse_alg_id(const uint8_t *p, size_t rem,
                        const uint8_t **oid_out, size_t *oid_len_out,
                        uint32_t *alg_out, bool *params_out, size_t *tlv_total) {
    const uint8_t *seq = NULL;
    size_t seq_len = 0, seq_tlv = 0;
    if (der_tlv(p, rem, 0x30, &seq, &seq_len, &seq_tlv) != 0) return -1;

    const uint8_t *oid = NULL;
    size_t oid_len = 0, oid_tlv = 0;
    if (der_tlv(seq, seq_len, 0x06, &oid, &oid_len, &oid_tlv) != 0) return -1;
    if (oid_len == 0) return -1;

    bool params = false;
    if (oid_tlv < seq_len) {
        /* parameters present: must be exactly one well-formed TLV */
        const uint8_t *pv = NULL;
        size_t pv_len = 0, pv_tlv = 0;
        if (der_tlv(seq + oid_tlv, seq_len - oid_tlv, 0xFF, &pv, &pv_len, &pv_tlv) != 0) return -1;
        if (oid_tlv + pv_tlv != seq_len) return -1;
        params = true;
    }

    *oid_out = seq; /* the OID TLV starts at the SEQUENCE value */
    *oid_len_out = oid_tlv;
    *alg_out = identify_ml_dsa_oid(seq, oid_tlv);
    *params_out = params;
    *tlv_total = seq_tlv;
    return 0;
}

static int two_digits(const uint8_t *s, int *out) {
    if (s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9') return -1;
    *out = (s[0] - '0') * 10 + (s[1] - '0');
    return 0;
}

static int is_leap(int year) {
    return (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0));
}

static int days_in_month(int year, int month) {
    static const int dm[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (month == 2 && is_leap(year)) return 29;
    return dm[month - 1];
}

/* Days from 1970-01-01 to year-month-day (proleptic Gregorian), no timegm. */
static int64_t days_from_civil(int year, int month, int day) {
    int64_t y = year - (month <= 2 ? 1 : 0);
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t mp = (month + 9) % 12;
    int64_t doy = (153 * mp + 2) / 5 + day - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

/* UTCTime YYMMDDHHMMSSZ or GeneralizedTime YYYYMMDDHHMMSSZ, 'Z' only. */
static int parse_time(const uint8_t *p, size_t rem, int64_t *epoch_out, size_t *consumed) {
    if (rem < 2) return -1;
    uint8_t tag = p[0];
    if (tag != 0x17 && tag != 0x18) return -1;
    const uint8_t *v = NULL;
    size_t vlen = 0, tlv = 0;
    if (der_tlv(p, rem, tag, &v, &vlen, &tlv) != 0) return -1;

    int year = 0, mo = 0, d = 0, H = 0, M = 0, S = 0;
    const uint8_t *q = v;
    if (tag == 0x17) {
        if (vlen != 13 || v[12] != 'Z') return -1;
        int yy = 0;
        if (two_digits(q, &yy) != 0) return -1;
        year = (yy >= 50) ? 1900 + yy : 2000 + yy; /* RFC 5280 4.1.2.5.1 */
        q += 2;
    } else {
        if (vlen != 15 || v[14] != 'Z') return -1;
        int hi = 0, lo = 0;
        if (two_digits(q, &hi) != 0 || two_digits(q + 2, &lo) != 0) return -1;
        year = hi * 100 + lo;
        q += 4;
    }
    if (two_digits(q, &mo) != 0 || two_digits(q + 2, &d) != 0 || two_digits(q + 4, &H) != 0 ||
        two_digits(q + 6, &M) != 0 || two_digits(q + 8, &S) != 0) {
        return -1;
    }
    if (mo < 1 || mo > 12 || d < 1 || d > days_in_month(year, mo) || H > 23 || M > 59 || S > 59) return -1;

    *epoch_out = days_from_civil(year, mo, d) * 86400LL + (int64_t)H * 3600LL + (int64_t)M * 60LL + (int64_t)S;
    *consumed = tlv;
    return 0;
}

int x509_parse_cert(const uint8_t *der, size_t der_len, x509_cert_t *cert) {
    if (!der || !cert || der_len == 0) {
        return X509_NRC_INVALID_FORMAT;
    }
    memset(cert, 0, sizeof(*cert));
    cert->raw = der;
    cert->raw_len = der_len;

    const uint8_t *v = NULL;
    size_t vlen = 0, tlv = 0;

    /* Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue } */
    if (der_tlv(der, der_len, 0x30, &v, &vlen, &tlv) != 0 || tlv != der_len) {
        return X509_NRC_INVALID_FORMAT;
    }
    const uint8_t *cur = v;
    size_t rem = vlen;

    const uint8_t *tbs = NULL;
    size_t tbs_len = 0;
    if (der_tlv(cur, rem, 0x30, &tbs, &tbs_len, &tlv) != 0) return X509_NRC_INVALID_FORMAT;
    cert->tbs_raw = cur;
    cert->tbs_len = tlv;
    cur += tlv;
    rem -= tlv;

    if (parse_alg_id(cur, rem, &cert->outer_sig_oid, &cert->outer_sig_oid_len,
                     &cert->outer_sig_alg, &cert->outer_sig_params, &tlv) != 0) {
        return X509_NRC_INVALID_FORMAT;
    }
    cur += tlv;
    rem -= tlv;

    if (der_tlv(cur, rem, 0x03, &v, &vlen, &tlv) != 0 || tlv != rem) return X509_NRC_INVALID_FORMAT;
    if (vlen < 2 || v[0] != 0x00) return X509_NRC_INVALID_FORMAT; /* unused bits must be 0 */
    cert->sig_raw = v + 1;
    cert->sig_len = vlen - 1;

    /* TBSCertificate ::= SEQUENCE { version [0] EXPLICIT, serialNumber, signature,
     *   issuer, validity, subject, subjectPublicKeyInfo, [1], [2], [3] } */
    cur = tbs;
    rem = tbs_len;

    /* version must be present and v3 (INTEGER 2) */
    if (der_tlv(cur, rem, 0xA0, &v, &vlen, &tlv) != 0) return X509_NRC_INVALID_FORMAT;
    {
        const uint8_t *iv = NULL;
        size_t ivlen = 0, itlv = 0;
        if (der_tlv(v, vlen, 0x02, &iv, &ivlen, &itlv) != 0 || itlv != vlen) return X509_NRC_INVALID_FORMAT;
        if (ivlen != 1 || iv[0] != 0x02) return X509_NRC_INVALID_FORMAT;
    }
    cur += tlv;
    rem -= tlv;

    /* serialNumber */
    if (der_tlv(cur, rem, 0x02, &v, &vlen, &tlv) != 0 || vlen == 0 || vlen > 20) return X509_NRC_INVALID_FORMAT;
    cur += tlv;
    rem -= tlv;

    /* signature */
    if (parse_alg_id(cur, rem, &cert->tbs_sig_oid, &cert->tbs_sig_oid_len,
                     &cert->tbs_sig_alg, &cert->tbs_sig_params, &tlv) != 0) {
        return X509_NRC_INVALID_FORMAT;
    }
    cur += tlv;
    rem -= tlv;

    /* issuer */
    if (der_tlv(cur, rem, 0x30, &v, &vlen, &tlv) != 0) return X509_NRC_INVALID_FORMAT;
    cert->issuer_raw = cur;
    cert->issuer_len = tlv;
    cur += tlv;
    rem -= tlv;

    /* validity ::= SEQUENCE { notBefore Time, notAfter Time } */
    if (der_tlv(cur, rem, 0x30, &v, &vlen, &tlv) != 0) return X509_NRC_INVALID_FORMAT;
    {
        size_t used = 0, c = 0;
        if (parse_time(v, vlen, &cert->not_before, &c) != 0) return X509_NRC_INVALID_FORMAT;
        used += c;
        if (parse_time(v + used, vlen - used, &cert->not_after, &c) != 0) return X509_NRC_INVALID_FORMAT;
        used += c;
        if (used != vlen) return X509_NRC_INVALID_FORMAT;
    }
    cur += tlv;
    rem -= tlv;

    /* subject */
    if (der_tlv(cur, rem, 0x30, &v, &vlen, &tlv) != 0) return X509_NRC_INVALID_FORMAT;
    cert->subject_raw = cur;
    cert->subject_len = tlv;
    cur += tlv;
    rem -= tlv;

    /* subjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey BIT STRING } */
    if (der_tlv(cur, rem, 0x30, &v, &vlen, &tlv) != 0) return X509_NRC_INVALID_FORMAT;
    {
        size_t atlv = 0;
        if (parse_alg_id(v, vlen, &cert->spki_oid, &cert->spki_oid_len,
                         &cert->spki_alg, &cert->spki_params, &atlv) != 0) {
            return X509_NRC_INVALID_FORMAT;
        }
        const uint8_t *bv = NULL;
        size_t bvlen = 0, btlv = 0;
        if (der_tlv(v + atlv, vlen - atlv, 0x03, &bv, &bvlen, &btlv) != 0 || atlv + btlv != vlen) {
            return X509_NRC_INVALID_FORMAT;
        }
        if (bvlen < 2 || bv[0] != 0x00) return X509_NRC_INVALID_FORMAT;
        cert->pk_raw = bv + 1;
        cert->pk_len = bvlen - 1;
    }
    cur += tlv;
    rem -= tlv;

    /* Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3]: must be
     * well-formed and use exactly the remaining bytes. Content is not checked. */
    while (rem > 0) {
        if (cur[0] != 0x81 && cur[0] != 0x82 && cur[0] != 0xA3) return X509_NRC_INVALID_FORMAT;
        if (der_tlv(cur, rem, 0xFF, &v, &vlen, &tlv) != 0) return X509_NRC_INVALID_FORMAT;
        cur += tlv;
        rem -= tlv;
    }
    return 0;
}

int x509_check_algorithms(const x509_cert_t *cert) {
    if (!cert) return X509_NRC_INVALID_FORMAT;
    if (cert->outer_sig_alg == 0 || cert->outer_sig_params ||
        cert->spki_alg == 0 || cert->spki_params) {
        return X509_NRC_INVALID_TYPE;
    }
    if (cert->tbs_sig_params ||
        cert->tbs_sig_oid_len != cert->outer_sig_oid_len ||
        memcmp(cert->tbs_sig_oid, cert->outer_sig_oid, cert->outer_sig_oid_len) != 0) {
        return X509_NRC_INVALID_CONTENT;
    }
    if (cert->pk_len != x509_mldsa_pk_len(cert->spki_alg)) {
        return X509_NRC_INVALID_CONTENT;
    }
    return 0;
}

int x509_verify_cert_fields(const x509_cert_t *cert, const x509_cert_t *ca_cert,
                            int64_t now_epoch, bool skip_time_check) {
    if (!cert || !ca_cert) {
        return X509_NRC_CHAIN_FAIL;
    }
    if (cert->issuer_len != ca_cert->subject_len ||
        memcmp(cert->issuer_raw, ca_cert->subject_raw, cert->issuer_len) != 0) {
        return X509_NRC_CHAIN_FAIL;
    }
    if (!skip_time_check) {
        if (now_epoch < cert->not_before || now_epoch > cert->not_after) {
            return X509_NRC_TIME_EXPIRED;
        }
    }
    return 0;
}

int x509_check_cert(const uint8_t *der, size_t der_len, const x509_cert_t *ca_cert,
                    int64_t now_epoch, bool skip_time_check, x509_cert_t *out) {
    int rc = x509_parse_cert(der, der_len, out);
    if (rc != 0) return rc;
    rc = x509_check_algorithms(out);
    if (rc != 0) return rc;
    return x509_verify_cert_fields(out, ca_cert, now_epoch, skip_time_check);
}
