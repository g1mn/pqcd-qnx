#include "pqc_core.h"
#include "pqc_wire.h"
#include "pqc_stats.h"
#include "pqc_time.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <errno.h>

#define TEST_ASSERT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "TEST FAILED: %s (line %d): %s\n", __func__, __LINE__, msg); \
        exit(1); \
    } \
} while(0)

static void test_wire_roundtrip(void) {
    printf("Testing wire encode/decode roundtrip...\n");

    /* Request header roundtrip */
    pqc_req_header_t req_in;
    memset(&req_in, 0, sizeof(req_in));
    req_in.magic = PQC_MAGIC;
    req_in.version = PQC_VERSION;
    req_in.op = PQC_OP_SIGN;
    req_in.req_id = 0x12345678U;
    req_in.slot = 3;
    req_in.alg = 44;
    req_in.client_prio = 50;
    req_in.msg_len = 100;
    req_in.sig_len = 0;
    req_in.pk_len = 0;
    req_in.t_send_ns = 9876543210ULL;
    req_in.ctx_len = 0;

    uint8_t req_buf[PQC_REQ_HEADER_SIZE];
    TEST_ASSERT(pqc_encode_req_header(&req_in, req_buf, sizeof(req_buf)) == 0, "encode req header");

    pqc_req_header_t req_out;
    memset(&req_out, 0, sizeof(req_out));
    TEST_ASSERT(pqc_decode_req_header(req_buf, sizeof(req_buf), &req_out) == 0, "decode req header");

    TEST_ASSERT(req_out.magic == req_in.magic, "req magic mismatch");
    TEST_ASSERT(req_out.version == req_in.version, "req version mismatch");
    TEST_ASSERT(req_out.op == req_in.op, "req op mismatch");
    TEST_ASSERT(req_out.req_id == req_in.req_id, "req req_id mismatch");
    TEST_ASSERT(req_out.slot == req_in.slot, "req slot mismatch");
    TEST_ASSERT(req_out.alg == req_in.alg, "req alg mismatch");
    TEST_ASSERT(req_out.client_prio == req_in.client_prio, "req client_prio mismatch");
    TEST_ASSERT(req_out.msg_len == req_in.msg_len, "req msg_len mismatch");
    TEST_ASSERT(req_out.sig_len == req_in.sig_len, "req sig_len mismatch");
    TEST_ASSERT(req_out.pk_len == req_in.pk_len, "req pk_len mismatch");
    TEST_ASSERT(req_out.t_send_ns == req_in.t_send_ns, "req t_send_ns mismatch");
    TEST_ASSERT(pqc_validate_req_header(&req_out) == 0, "validate req header");

    /* ctx_len (offset 44): VERIFY only, at most 255 bytes, carried through the codec */
    req_out.op = PQC_OP_VERIFY;
    req_out.alg = 65;
    req_out.ctx_len = 255;
    TEST_ASSERT(pqc_encode_req_header(&req_out, req_buf, sizeof(req_buf)) == 0, "encode ctx header");
    pqc_req_header_t req_ctx;
    TEST_ASSERT(pqc_decode_req_header(req_buf, sizeof(req_buf), &req_ctx) == 0 && req_ctx.ctx_len == 255,
                "ctx_len roundtrip");
    TEST_ASSERT(pqc_validate_req_header(&req_ctx) == 0, "VERIFY with ctx_len 255 is valid");
    req_ctx.ctx_len = 256;
    TEST_ASSERT(pqc_validate_req_header(&req_ctx) == -EMSGSIZE, "ctx_len 256 must be refused");
    req_ctx.ctx_len = 1;
    req_ctx.op = PQC_OP_SIGN;
    TEST_ASSERT(pqc_validate_req_header(&req_ctx) == -EINVAL, "ctx_len on SIGN must be refused");

    /* Response header roundtrip */
    pqc_rsp_header_t rsp_in;
    memset(&rsp_in, 0, sizeof(rsp_in));
    rsp_in.magic = PQC_MAGIC;
    rsp_in.req_id = 0x87654321U;
    rsp_in.status = 0;
    rsp_in.out_len = 2420;
    rsp_in.t_recv_ns = 1111111ULL;
    rsp_in.t_reply_ns = 2222222ULL;

    uint8_t rsp_buf[PQC_RSP_HEADER_SIZE];
    TEST_ASSERT(pqc_encode_rsp_header(&rsp_in, rsp_buf, sizeof(rsp_buf)) == 0, "encode rsp header");

    pqc_rsp_header_t rsp_out;
    memset(&rsp_out, 0, sizeof(rsp_out));
    TEST_ASSERT(pqc_decode_rsp_header(rsp_buf, sizeof(rsp_buf), &rsp_out) == 0, "decode rsp header");

    TEST_ASSERT(rsp_out.magic == rsp_in.magic, "rsp magic mismatch");
    TEST_ASSERT(rsp_out.req_id == rsp_in.req_id, "rsp req_id mismatch");
    TEST_ASSERT(rsp_out.status == rsp_in.status, "rsp status mismatch");
    TEST_ASSERT(rsp_out.out_len == rsp_in.out_len, "rsp out_len mismatch");
    TEST_ASSERT(rsp_out.t_recv_ns == rsp_in.t_recv_ns, "rsp t_recv_ns mismatch");
    TEST_ASSERT(rsp_out.t_reply_ns == rsp_in.t_reply_ns, "rsp t_reply_ns mismatch");

    /* Validation edge cases */
    pqc_req_header_t bad_req = req_in;
    bad_req.magic = 0x1234;
    TEST_ASSERT(pqc_validate_req_header(&bad_req) < 0, "bad magic accepted");

    bad_req = req_in;
    bad_req.msg_len = PQC_MAX_MSG_LEN + 1;
    TEST_ASSERT(pqc_validate_req_header(&bad_req) < 0, "excess msg_len accepted");

    bad_req = req_in;
    bad_req.slot = PQC_MAX_SLOTS;
    TEST_ASSERT(pqc_validate_req_header(&bad_req) < 0, "excess slot accepted");

    printf("Wire tests passed.\n");
}

static void test_stats_percentiles(void) {
    printf("Testing stats nearest-rank percentiles...\n");

    /* Known inputs: 1 to 100 us */
    uint32_t samples[100];
    for (size_t i = 0; i < 100; i++) {
        samples[i] = (uint32_t)(i + 1);
    }

    uint32_t p50 = pqc_calc_nearest_rank_percentile(samples, 100, 50.0);
    uint32_t p99 = pqc_calc_nearest_rank_percentile(samples, 100, 99.0);
    uint32_t pmax = samples[99];

    TEST_ASSERT(p50 == 50, "p50 must be 50");
    TEST_ASSERT(p99 == 99, "p99 must be 99");
    TEST_ASSERT(pmax == 100, "max must be 100");

    /* Record into priority 10 */
    pqc_stats_reset();
    for (size_t i = 0; i < 100; i++) {
        pqc_stats_record(10, samples[i], samples[i], false);
    }

    char stat_buf[2048];
    int len = pqc_stats_format(stat_buf, sizeof(stat_buf), "direct", 1, "caller");
    TEST_ASSERT(len > 0, "stats format failed");
    TEST_ASSERT(strstr(stat_buf, "10 100 100 50 99 100 0 0 50 99") != NULL, "stats row content mismatch");
    TEST_ASSERT(strstr(stat_buf, "all 100 100 50 99 100 0 0 50 99") != NULL, "all row content mismatch");

    printf("Stats tests passed.\n");
}

static void test_crypto_core(void) {
    printf("Testing crypto core functions (ML-DSA-44)...\n");

    TEST_ASSERT(pqc_core_init() == 0, "pqc_core_init failed");

    /* Generate key in slot 0 */
    TEST_ASSERT(pqc_core_gen_key(0, 44, NULL) == 0, "gen key slot 0 failed");

    /* Get public key */
    uint8_t pk[2592];
    size_t pk_len = sizeof(pk);
    uint32_t alg = 0;
    TEST_ASSERT(pqc_core_get_pubkey(0, pk, &pk_len, &alg) == 0, "get pubkey failed");
    TEST_ASSERT(alg == 44, "alg should be 44");
    TEST_ASSERT(pk_len == pqc_core_pk_len(44), "pk length mismatch");

    /* Sign message */
    const char *test_msg = "Test message for PQC service verification";
    size_t test_msg_len = strlen(test_msg);
    uint8_t sig[4627];
    size_t sig_len = sizeof(sig);

    TEST_ASSERT(pqc_core_sign(0, (const uint8_t *)test_msg, test_msg_len, sig, &sig_len) == 0, "sign failed");
    TEST_ASSERT(sig_len == pqc_core_sig_len(44), "signature length mismatch");

    /* Verify valid signature -> must return 0 */
    int vrc = pqc_core_verify(44, (const uint8_t *)test_msg, test_msg_len, sig, sig_len, pk, pk_len);
    TEST_ASSERT(vrc == 0, "valid signature verification failed");

    /* Mutate 1 byte in message -> must return 1 */
    uint8_t tampered_msg[128];
    memcpy(tampered_msg, test_msg, test_msg_len);
    tampered_msg[0] ^= 0x01;
    vrc = pqc_core_verify(44, tampered_msg, test_msg_len, sig, sig_len, pk, pk_len);
    TEST_ASSERT(vrc == 1, "tampered message verification should return 1 (invalid)");

    /* Mutate 1 byte in signature -> must return 1 */
    uint8_t tampered_sig[4627];
    memcpy(tampered_sig, sig, sig_len);
    tampered_sig[10] ^= 0x01;
    vrc = pqc_core_verify(44, (const uint8_t *)test_msg, test_msg_len, tampered_sig, sig_len, pk, pk_len);
    TEST_ASSERT(vrc == 1, "tampered signature verification should return 1 (invalid)");

    /* Invalid slot check */
    TEST_ASSERT(pqc_core_sign(PQC_MAX_SLOTS, (const uint8_t *)test_msg, test_msg_len, sig, &sig_len) != 0,
                "invalid slot should fail");
    TEST_ASSERT(pqc_core_sign(7, (const uint8_t *)test_msg, test_msg_len, sig, &sig_len) != 0,
                "uninitialized slot should fail");

    /* Length checks: a signature of the wrong length is an invalid signature (1),
     * a public key of the wrong length is a caller error (negative). */
    TEST_ASSERT(pqc_core_verify(44, (const uint8_t *)test_msg, test_msg_len, sig, sig_len - 1, pk, pk_len) == 1,
                "short signature should return 1 (invalid)");
    TEST_ASSERT(pqc_core_verify(44, (const uint8_t *)test_msg, test_msg_len, sig, sig_len, pk, pk_len - 1) < 0,
                "short public key should return negative error");

    /* Signature buffer smaller than the signature must be refused before signing. */
    size_t small = pqc_core_sig_len(44) - 1;
    TEST_ASSERT(pqc_core_sign(0, (const uint8_t *)test_msg, test_msg_len, sig, &small) == -ENOSPC,
                "short signature buffer should return -ENOSPC");

    /* Key spec parsing: strict slot field, path length limits. */
    {
        uint32_t s = 0, a = 0;
        char skp[64], pkp[64];
        TEST_ASSERT(pqc_core_parse_keyspec("2:ML-DSA-65:a.sk:a.pk", &s, &a, skp, sizeof(skp), pkp, sizeof(pkp)) == 0,
                    "keyspec with pk path");
        TEST_ASSERT(s == 2 && a == 65 && strcmp(skp, "a.sk") == 0 && strcmp(pkp, "a.pk") == 0, "keyspec fields");
        TEST_ASSERT(pqc_core_parse_keyspec("8:ML-DSA-65:a.sk", &s, &a, skp, sizeof(skp), pkp, sizeof(pkp)) != 0,
                    "slot 8 must be refused");
        TEST_ASSERT(pqc_core_parse_keyspec("1x:ML-DSA-65:a.sk", &s, &a, skp, sizeof(skp), pkp, sizeof(pkp)) != 0,
                    "slot with trailing text must be refused");
        TEST_ASSERT(pqc_core_parse_keyspec("1:ML-DSA-99:a.sk", &s, &a, skp, sizeof(skp), pkp, sizeof(pkp)) != 0,
                    "unknown algorithm must be refused");
    }

    /* Every parameter set: sign, verify, tamper. */
    const uint32_t algs[3] = {44, 65, 87};
    for (size_t i = 0; i < 3; i++) {
        uint32_t al = algs[i];
        TEST_ASSERT(pqc_core_gen_key(1, al, NULL) == 0, "gen key slot 1 failed");
        uint8_t pk2[2592];
        size_t pk2_len = sizeof(pk2);
        uint32_t al2 = 0;
        TEST_ASSERT(pqc_core_get_pubkey(1, pk2, &pk2_len, &al2) == 0 && al2 == al, "get pubkey slot 1");
        uint8_t sig2[4627];
        size_t sig2_len = sizeof(sig2);
        TEST_ASSERT(pqc_core_sign(1, (const uint8_t *)test_msg, test_msg_len, sig2, &sig2_len) == 0, "sign slot 1");
        TEST_ASSERT(sig2_len == pqc_core_sig_len(al), "sig length per alg");
        TEST_ASSERT(pqc_core_verify(al, (const uint8_t *)test_msg, test_msg_len, sig2, sig2_len, pk2, pk2_len) == 0,
                    "verify per alg");
        /* The signature was made with the empty context: an empty ctx verifies, any other ctx does not. */
        TEST_ASSERT(pqc_core_verify_ctx(al, (const uint8_t *)test_msg, test_msg_len, NULL, 0,
                                        sig2, sig2_len, pk2, pk2_len) == 0, "empty ctx verifies");
        TEST_ASSERT(pqc_core_verify_ctx(al, (const uint8_t *)test_msg, test_msg_len, (const uint8_t *)"x", 1,
                                        sig2, sig2_len, pk2, pk2_len) == 1, "other ctx must not verify");
        sig2[sig2_len - 1] ^= 0x80;
        TEST_ASSERT(pqc_core_verify(al, (const uint8_t *)test_msg, test_msg_len, sig2, sig2_len, pk2, pk2_len) == 1,
                    "tampered signature per alg");
    }

    pqc_core_shutdown();
    printf("Crypto core tests passed.\n");
}

int main(void) {
    printf("Starting PQC core unit tests...\n");
    test_wire_roundtrip();
    test_stats_percentiles();
    test_crypto_core();
    printf("ALL CORE TESTS PASSED SUCCESSFULLY.\n");
    return 0;
}
