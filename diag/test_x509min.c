/*
 * Tests for diag/x509min.c and diag/uds29.c.
 *
 * 1. Hand-made malformed DER (truncated, long length, non-minimal length,
 *    trailing bytes, unused bits).
 * 2. Certificates built here with real ML-DSA keys (generated in this process
 *    through the pqcd core API, direct backend), then the full 0x29 flow:
 *    0x02 with ECU proof, 0x03 with tester proof, write after authentication,
 *    and every rejection NRC in the documented order.
 * 3. Optional: X509_TEST_CERT and X509_TEST_CA (DER files) are parsed, the
 *    issuer is matched, and the CA signature is checked.
 *
 * No OQS_ call here: key generation and signing go through pqc_core_* and
 * pqc_backend_*.
 */

#include "x509min.h"
#include "uds29.h"
#include "pqc_core.h"
#include "pqc_backend.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int g_checks = 0;

#define CHECK(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "TEST FAILED: %s (line %d): %s\n", __func__, __LINE__, msg); \
        exit(1); \
    } \
} while (0)

/* ---------- tiny DER writer ---------- */

typedef struct {
    uint8_t b[16384];
    size_t n;
} der_t;

static void put_raw(der_t *d, const void *p, size_t len) {
    if (d->n + len > sizeof(d->b)) {
        fprintf(stderr, "DER buffer full\n");
        exit(1);
    }
    memcpy(d->b + d->n, p, len);
    d->n += len;
}

static void put_tlv(der_t *d, uint8_t tag, const uint8_t *v, size_t len) {
    uint8_t h[6];
    size_t hn = 0;
    h[hn++] = tag;
    if (len < 0x80) {
        h[hn++] = (uint8_t)len;
    } else if (len < 0x100) {
        h[hn++] = 0x81;
        h[hn++] = (uint8_t)len;
    } else {
        h[hn++] = 0x82;
        h[hn++] = (uint8_t)(len >> 8);
        h[hn++] = (uint8_t)len;
    }
    put_raw(d, h, hn);
    put_raw(d, v, len);
}

static void wrap(der_t *out, uint8_t tag, const der_t *in) {
    put_tlv(out, tag, in->b, in->n);
}

static const uint8_t OID44[] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11};
static const uint8_t OID65[] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12};
static const uint8_t OID_RSA[] = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B};

static void alg_id(der_t *out, const uint8_t *oid_tlv, size_t oid_len, int with_null_params) {
    der_t s = {0};
    put_raw(&s, oid_tlv, oid_len);
    if (with_null_params) {
        const uint8_t null_tlv[2] = {0x05, 0x00};
        put_raw(&s, null_tlv, 2);
    }
    wrap(out, 0x30, &s);
}

static void name(der_t *out, const char *cn) {
    der_t atv = {0}, set = {0}, seq = {0};
    const uint8_t oid_cn[] = {0x06, 0x03, 0x55, 0x04, 0x03};
    put_raw(&atv, oid_cn, sizeof(oid_cn));
    put_tlv(&atv, 0x0C, (const uint8_t *)cn, strlen(cn));
    wrap(&seq, 0x30, &atv);
    wrap(&set, 0x31, &seq);
    wrap(out, 0x30, &set);
}

typedef struct {
    const uint8_t *tbs_oid; size_t tbs_oid_len; int tbs_params;
    const uint8_t *out_oid; size_t out_oid_len; int out_params;
    const uint8_t *spki_oid; size_t spki_oid_len;
    const char *issuer;
    const char *subject;
    const char *not_before; /* UTCTime YYMMDDHHMMSSZ */
    const char *not_after;
    const uint8_t *pk; size_t pk_len;
    uint32_t signer_slot;
    int tamper_tbs_after_sign;
} cert_spec_t;

/* Build and sign a certificate; returns DER length in out. */
static void build_cert(const cert_spec_t *c, der_t *out) {
    der_t tbs_body = {0}, tbs = {0};

    der_t ver = {0};
    const uint8_t v3[3] = {0x02, 0x01, 0x02};
    put_raw(&ver, v3, 3);
    wrap(&tbs_body, 0xA0, &ver);
    const uint8_t serial[3] = {0x02, 0x01, 0x07};
    put_raw(&tbs_body, serial, 3);
    alg_id(&tbs_body, c->tbs_oid, c->tbs_oid_len, c->tbs_params);
    name(&tbs_body, c->issuer);
    der_t val = {0};
    put_tlv(&val, 0x17, (const uint8_t *)c->not_before, 13);
    put_tlv(&val, 0x17, (const uint8_t *)c->not_after, 13);
    wrap(&tbs_body, 0x30, &val);
    name(&tbs_body, c->subject);
    der_t spki = {0};
    alg_id(&spki, c->spki_oid, c->spki_oid_len, 0);
    uint8_t *bits = (uint8_t *)malloc(c->pk_len + 1);
    bits[0] = 0x00;
    memcpy(bits + 1, c->pk, c->pk_len);
    put_tlv(&spki, 0x03, bits, c->pk_len + 1);
    free(bits);
    wrap(&tbs_body, 0x30, &spki);
    wrap(&tbs, 0x30, &tbs_body);

    uint8_t sig[4627];
    size_t sig_len = sizeof(sig);
    CHECK(pqc_core_sign(c->signer_slot, tbs.b, tbs.n, sig, &sig_len) == 0, "sign tbs");
    if (c->tamper_tbs_after_sign) {
        tbs.b[tbs.n - 1] ^= 0x01; /* last byte of the public key */
    }

    der_t body = {0};
    put_raw(&body, tbs.b, tbs.n);
    alg_id(&body, c->out_oid, c->out_oid_len, c->out_params);
    uint8_t sbits[4628];
    sbits[0] = 0x00;
    memcpy(sbits + 1, sig, sig_len);
    put_tlv(&body, 0x03, sbits, sig_len + 1);
    out->n = 0;
    wrap(out, 0x30, &body);
}

/* ---------- UDS helpers ---------- */

static size_t req_29_02(uint8_t *pdu, const der_t *cert, const uint8_t *chal, size_t chal_len) {
    size_t o = 0;
    pdu[o++] = 0x29;
    pdu[o++] = 0x02;
    pdu[o++] = 0x00; /* commCfg */
    pdu[o++] = (uint8_t)(cert->n >> 8);
    pdu[o++] = (uint8_t)cert->n;
    memcpy(pdu + o, cert->b, cert->n);
    o += cert->n;
    pdu[o++] = (uint8_t)(chal_len >> 8);
    pdu[o++] = (uint8_t)chal_len;
    memcpy(pdu + o, chal, chal_len);
    o += chal_len;
    return o;
}

static uint8_t run(uds_session_t *s, const uds_config_t *cfg, const uint8_t *pdu, size_t len,
                   uint8_t *rsp, size_t *rsp_len) {
    *rsp_len = 0;
    CHECK(uds_process_request(s, cfg, pdu, len, rsp, 32768, rsp_len) == 0, "uds_process_request rc");
    CHECK(*rsp_len >= 2, "response not empty");
    return rsp[0] == 0x7F ? rsp[2] : 0x00; /* NRC or 0 for positive */
}

static void test_der_boundaries(void) {
    x509_cert_t cert;
    const uint8_t truncated[] = {0x30, 0x82, 0x01, 0x00, 0x30, 0x05};
    CHECK(x509_parse_cert(truncated, sizeof(truncated), &cert) == X509_NRC_INVALID_FORMAT, "truncated");
    const uint8_t five_len_bytes[] = {0x30, 0x85, 0x00, 0x00, 0x00, 0x01, 0x00};
    CHECK(x509_parse_cert(five_len_bytes, sizeof(five_len_bytes), &cert) == X509_NRC_INVALID_FORMAT, "len bytes > 4");
    const uint8_t indefinite[] = {0x30, 0x80, 0x00, 0x00};
    CHECK(x509_parse_cert(indefinite, sizeof(indefinite), &cert) == X509_NRC_INVALID_FORMAT, "indefinite length");
    const uint8_t non_minimal[] = {0x30, 0x81, 0x02, 0x05, 0x00};
    CHECK(x509_parse_cert(non_minimal, sizeof(non_minimal), &cert) == X509_NRC_INVALID_FORMAT, "non-minimal length");
    const uint8_t trailing[] = {0x30, 0x02, 0x05, 0x00, 0xFF};
    CHECK(x509_parse_cert(trailing, sizeof(trailing), &cert) == X509_NRC_INVALID_FORMAT, "trailing bytes");
    const uint8_t huge_len[] = {0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 0x00};
    CHECK(x509_parse_cert(huge_len, sizeof(huge_len), &cert) == X509_NRC_INVALID_FORMAT, "length beyond buffer");
    CHECK(x509_parse_cert(truncated, 0, &cert) == X509_NRC_INVALID_FORMAT, "empty input");
}

static void test_flow(void) {
    CHECK(pqc_core_init() == 0, "core init");
    /* slot 0 ECU (ML-DSA-65), slot 1 CA (ML-DSA-44), slot 2 tester (ML-DSA-44), slot 3 other CA */
    CHECK(pqc_core_gen_key(0, 65, NULL) == 0, "gen ecu");
    CHECK(pqc_core_gen_key(1, 44, NULL) == 0, "gen ca");
    CHECK(pqc_core_gen_key(2, 44, NULL) == 0, "gen tester");
    CHECK(pqc_core_gen_key(3, 44, NULL) == 0, "gen other ca");
    uint8_t ca_pk[2592], te_pk[2592], ecu_pk[2592];
    size_t ca_pk_len = sizeof(ca_pk), te_pk_len = sizeof(te_pk), ecu_pk_len = sizeof(ecu_pk);
    uint32_t a = 0;
    CHECK(pqc_core_get_pubkey(1, ca_pk, &ca_pk_len, &a) == 0, "ca pk");
    CHECK(pqc_core_get_pubkey(2, te_pk, &te_pk_len, &a) == 0, "tester pk");
    CHECK(pqc_core_get_pubkey(0, ecu_pk, &ecu_pk_len, &a) == 0, "ecu pk");

    cert_spec_t base = {
        OID44, sizeof(OID44), 0, OID44, sizeof(OID44), 0, OID44, sizeof(OID44),
        "Demo CA", "Demo Tester", "250101000000Z", "491231235959Z",
        te_pk, te_pk_len, 1, 0
    };
    cert_spec_t ca_self = base;
    ca_self.issuer = "Demo CA";
    ca_self.subject = "Demo CA";
    ca_self.pk = ca_pk;
    ca_self.pk_len = ca_pk_len;
    static der_t ca_der, good, ecu_cert;
    build_cert(&ca_self, &ca_der);
    build_cert(&base, &good);
    cert_spec_t ecu_spec = base;
    ecu_spec.subject = "Demo ECU";
    ecu_spec.spki_oid = OID65;
    ecu_spec.spki_oid_len = sizeof(OID65);
    ecu_spec.pk = ecu_pk;
    ecu_spec.pk_len = ecu_pk_len;
    build_cert(&ecu_spec, &ecu_cert);

    pqc_backend_t *be = pqc_backend_open("direct:");
    CHECK(be != NULL, "open direct backend");

    uds_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.backend = be;
    cfg.ecu_key_slot = 0;
    CHECK(x509_parse_cert(ca_der.b, ca_der.n, &cfg.ca_cert) == 0, "parse CA");
    CHECK(x509_check_algorithms(&cfg.ca_cert) == 0, "CA algorithms");
    cfg.has_ca = true;
    cfg.ecu_cert_der = ecu_cert.b;
    cfg.ecu_cert_len = ecu_cert.n;

    static uint8_t pdu[32768], rsp[32768];
    size_t rl = 0;
    uds_session_t s;
    uds_session_init(&s);
    uint8_t chal[32];
    for (size_t i = 0; i < sizeof(chal); i++) chal[i] = (uint8_t)(i * 7 + 1);

    /* Unauthenticated write and out-of-order 0x03 */
    const uint8_t wr[4] = {0x2E, 0xF1, 0xA0, 0x5A};
    CHECK(run(&s, &cfg, wr, 4, rsp, &rl) == 0x34, "write before auth -> 0x34");
    const uint8_t early03[6] = {0x29, 0x03, 0x00, 0x00, 0x00, 0x00};
    CHECK(run(&s, &cfg, early03, 6, rsp, &rl) == 0x24, "0x03 before cert -> 0x24");
    const uint8_t early03_eph[6] = {0x29, 0x03, 0x00, 0x00, 0x00, 0x01};
    CHECK(run(&s, &cfg, early03_eph, 6, rsp, &rl) == 0x24, "sequence 0x24 before value 0x31");
    const uint8_t short03[5] = {0x29, 0x03, 0x00, 0x00, 0x00};
    CHECK(run(&s, &cfg, short03, 5, rsp, &rl) == 0x13, "0x03 short -> 0x13");
    const uint8_t cfg08[2] = {0x29, 0x08};
    CHECK(run(&s, &cfg, cfg08, 2, rsp, &rl) == 0x00 && rsp[2] == 0x02, "0x29 0x08 -> APCE");

    /* Happy path: 0x02 then 0x03 */
    size_t n = req_29_02(pdu, &good, chal, sizeof(chal));
    CHECK(run(&s, &cfg, pdu, n, rsp, &rl) == 0x00, "0x02 accepted");
    CHECK(rsp[0] == 0x69 && rsp[1] == 0x02 && rsp[2] == 0x11, "0x02 positive layout");
    uint8_t srv_chal[32];
    CHECK(rsp[3] == 0x00 && rsp[4] == 32, "server challenge length 32");
    memcpy(srv_chal, rsp + 5, 32);
    size_t o = 37;
    size_t cert_len = ((size_t)rsp[o] << 8) | rsp[o + 1];
    CHECK(cert_len == ecu_cert.n && memcmp(rsp + o + 2, ecu_cert.b, cert_len) == 0, "ECU cert echoed");
    o += 2 + cert_len;
    size_t pown_len = ((size_t)rsp[o] << 8) | rsp[o + 1];
    CHECK(pown_len == 3309, "ECU proof is an ML-DSA-65 signature");
    uint8_t ecu_msg[64];
    memcpy(ecu_msg, "UDS29-APCE-POWN-SERVER", 22);
    memcpy(ecu_msg + 22, chal, sizeof(chal));
    CHECK(pqc_core_verify(65, ecu_msg, 22 + sizeof(chal), rsp + o + 2, pown_len, ecu_pk, ecu_pk_len) == 0,
          "ECU proof verifies with ECU public key");
    CHECK(rl == o + 2 + pown_len + 2, "0x02 response length");

    uint8_t te_msg[64];
    memcpy(te_msg, "UDS29-APCE-POWN-CLIENT", 22);
    memcpy(te_msg + 22, srv_chal, 32);
    uint8_t proof[4627];
    size_t proof_len = sizeof(proof);
    CHECK(pqc_core_sign(2, te_msg, 54, proof, &proof_len) == 0, "tester proof");

    /* Tampered proof first: 0x58 and back to IDLE */
    n = req_29_02(pdu, &good, chal, sizeof(chal));
    CHECK(run(&s, &cfg, pdu, n, rsp, &rl) == 0x00, "0x02 again");
    memcpy(srv_chal, rsp + 5, 32);
    memcpy(te_msg + 22, srv_chal, 32);
    proof_len = sizeof(proof);
    CHECK(pqc_core_sign(2, te_msg, 54, proof, &proof_len) == 0, "tester proof 2");
    o = 0;
    pdu[o++] = 0x29; pdu[o++] = 0x03;
    pdu[o++] = (uint8_t)(proof_len >> 8); pdu[o++] = (uint8_t)proof_len;
    memcpy(pdu + o, proof, proof_len);
    pdu[o + 10] ^= 0x01;
    o += proof_len;
    pdu[o++] = 0x00; pdu[o++] = 0x00;
    CHECK(run(&s, &cfg, pdu, o, rsp, &rl) == 0x58, "tampered proof -> 0x58");
    CHECK(s.state == UDS_STATE_IDLE, "state IDLE after 0x58");

    /* Correct proof after a fresh 0x02 */
    n = req_29_02(pdu, &good, chal, sizeof(chal));
    CHECK(run(&s, &cfg, pdu, n, rsp, &rl) == 0x00, "0x02 third");
    memcpy(te_msg + 22, rsp + 5, 32);
    proof_len = sizeof(proof);
    CHECK(pqc_core_sign(2, te_msg, 54, proof, &proof_len) == 0, "tester proof 3");
    o = 0;
    pdu[o++] = 0x29; pdu[o++] = 0x03;
    pdu[o++] = (uint8_t)(proof_len >> 8); pdu[o++] = (uint8_t)proof_len;
    memcpy(pdu + o, proof, proof_len);
    o += proof_len;
    pdu[o++] = 0x00; pdu[o++] = 0x00;
    CHECK(run(&s, &cfg, pdu, o, rsp, &rl) == 0x00 && rsp[2] == 0x12, "0x03 accepted -> 0x12");
    CHECK(s.state == UDS_STATE_AUTHENTICATED, "state AUTHENTICATED");
    CHECK(run(&s, &cfg, wr, 4, rsp, &rl) == 0x00 && rsp[0] == 0x6E, "write after auth");
    const uint8_t rd[3] = {0x22, 0xF1, 0xA0};
    CHECK(run(&s, &cfg, rd, 3, rsp, &rl) == 0x00 && rsp[3] == 0x5A, "read back written value");
    const uint8_t deauth[2] = {0x29, 0x00};
    CHECK(run(&s, &cfg, deauth, 2, rsp, &rl) == 0x00 && rsp[2] == 0x10, "deAuthenticate");
    CHECK(run(&s, &cfg, wr, 4, rsp, &rl) == 0x34, "write after deauth -> 0x34");

    /* Rejections in documented order */
    struct { const char *what; cert_spec_t spec; uint8_t nrc; } cases[8];
    size_t nc = 0;
    cases[nc].what = "outer alg RSA -> 0x53"; cases[nc].spec = base;
    cases[nc].spec.out_oid = OID_RSA; cases[nc].spec.out_oid_len = sizeof(OID_RSA); cases[nc].nrc = 0x53; nc++;
    cases[nc].what = "outer alg with NULL params -> 0x53"; cases[nc].spec = base;
    cases[nc].spec.out_params = 1; cases[nc].nrc = 0x53; nc++;
    cases[nc].what = "inner alg differs -> 0x55"; cases[nc].spec = base;
    cases[nc].spec.tbs_oid = OID65; cases[nc].spec.tbs_oid_len = sizeof(OID65); cases[nc].nrc = 0x55; nc++;
    cases[nc].what = "SPKI says 65 with a 44 key -> 0x55"; cases[nc].spec = base;
    cases[nc].spec.spki_oid = OID65; cases[nc].spec.spki_oid_len = sizeof(OID65); cases[nc].nrc = 0x55; nc++;
    cases[nc].what = "issuer mismatch -> 0x52"; cases[nc].spec = base;
    cases[nc].spec.issuer = "Other CA"; cases[nc].nrc = 0x52; nc++;
    cases[nc].what = "expired -> 0x50"; cases[nc].spec = base;
    cases[nc].spec.not_before = "200101000000Z"; cases[nc].spec.not_after = "210101000000Z"; cases[nc].nrc = 0x50; nc++;
    cases[nc].what = "signed by another key -> 0x51"; cases[nc].spec = base;
    cases[nc].spec.signer_slot = 3; cases[nc].nrc = 0x51; nc++;
    cases[nc].what = "tbs changed after signing -> 0x51"; cases[nc].spec = base;
    cases[nc].spec.tamper_tbs_after_sign = 1; cases[nc].nrc = 0x51; nc++;
    for (size_t i = 0; i < nc; i++) {
        static der_t bad;
        build_cert(&cases[i].spec, &bad);
        n = req_29_02(pdu, &bad, chal, sizeof(chal));
        uint8_t got = run(&s, &cfg, pdu, n, rsp, &rl);
        if (got != cases[i].nrc) {
            fprintf(stderr, "case '%s': got NRC 0x%02X\n", cases[i].what, got);
        }
        CHECK(got == cases[i].nrc, cases[i].what);
        CHECK(s.state == UDS_STATE_IDLE, "state IDLE after rejection");
    }

    /* Oversized public key in SPKI must be refused before any copy. */
    {
        static uint8_t big_pk[5000];
        memset(big_pk, 0xAB, sizeof(big_pk));
        cert_spec_t big = base;
        big.pk = big_pk;
        big.pk_len = sizeof(big_pk);
        static der_t bigc;
        build_cert(&big, &bigc);
        n = req_29_02(pdu, &bigc, chal, sizeof(chal));
        CHECK(run(&s, &cfg, pdu, n, rsp, &rl) == 0x55, "5000 byte public key -> 0x55");
    }

    /* Format errors through the UDS path */
    {
        static der_t cut;
        cut.n = 0;
        put_raw(&cut, good.b, good.n - 1);
        n = req_29_02(pdu, &cut, chal, sizeof(chal));
        CHECK(run(&s, &cfg, pdu, n, rsp, &rl) == 0x54, "truncated cert -> 0x54");
        n = req_29_02(pdu, &good, chal, 8);
        CHECK(run(&s, &cfg, pdu, n, rsp, &rl) == 0x31, "0x02 with 8 byte challenge -> 0x31");
        CHECK(run(&s, &cfg, pdu, n - 1, rsp, &rl) == 0x13, "length mismatch -> 0x13");
        n = req_29_02(pdu, &good, chal, sizeof(chal));
        pdu[2] = 0x01; /* commCfg not supported */
        CHECK(run(&s, &cfg, pdu, n, rsp, &rl) == 0x31, "commCfg 1 -> 0x31");
        CHECK(run(&s, &cfg, pdu, n - 1, rsp, &rl) == 0x13, "length 0x13 before commCfg 0x31");
        const uint8_t spr[2] = {0x29, 0x82};
        CHECK(run(&s, &cfg, spr, 2, rsp, &rl) == 0x12, "suppress bit -> 0x12");
        const uint8_t sid10[2] = {0x10, 0x01};
        CHECK(run(&s, &cfg, sid10, 2, rsp, &rl) == 0x11, "unknown SID -> 0x11");
    }

    /* No CA configured */
    {
        uds_config_t nocfg = cfg;
        nocfg.has_ca = false;
        n = req_29_02(pdu, &good, chal, sizeof(chal));
        CHECK(run(&s, &nocfg, pdu, n, rsp, &rl) == 0x22, "no CA -> 0x22");
    }

    pqc_backend_close(be);
    pqc_core_shutdown();
}

static void test_real_certs_if_provided(void) {
    const char *cert_path = getenv("X509_TEST_CERT");
    const char *ca_path = getenv("X509_TEST_CA");
    if (!cert_path || !ca_path) {
        printf("X509_TEST_CERT / X509_TEST_CA not set; external certificate check skipped.\n");
        return;
    }
    static uint8_t c_buf[32768], ca_buf[32768];
    FILE *fc = fopen(cert_path, "rb");
    CHECK(fc != NULL, "open X509_TEST_CERT");
    size_t c_len = fread(c_buf, 1, sizeof(c_buf), fc);
    fclose(fc);
    FILE *fca = fopen(ca_path, "rb");
    CHECK(fca != NULL, "open X509_TEST_CA");
    size_t ca_len = fread(ca_buf, 1, sizeof(ca_buf), fca);
    fclose(fca);

    x509_cert_t cert, ca;
    CHECK(x509_parse_cert(ca_buf, ca_len, &ca) == 0, "parse external CA");
    CHECK(x509_check_cert(c_buf, c_len, &ca, 0, true, &cert) == 0, "external cert steps 1 to 5");
    CHECK(pqc_core_init() == 0, "core init");
    CHECK(pqc_core_verify(ca.spki_alg, cert.tbs_raw, cert.tbs_len, cert.sig_raw, cert.sig_len,
                          ca.pk_raw, ca.pk_len) == 0, "external CA signature");
    pqc_core_shutdown();
    printf("External certificate verified.\n");
}

int main(void) {
    test_der_boundaries();
    test_flow();
    test_real_certs_if_provided();
    printf("diag tests passed: %d checks\n", g_checks);
    return 0;
}
