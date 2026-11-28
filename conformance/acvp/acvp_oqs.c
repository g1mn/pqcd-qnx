#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <oqs/oqs.h>

#ifdef OQS_ENABLE_SIG_ml_dsa_65
extern int PQCP_MLDSA_NATIVE_MLDSA65_C_verify_internal(
    const uint8_t *sig,
    size_t siglen,
    const uint8_t *m,
    size_t mlen,
    const uint8_t *pre,
    size_t prelen,
    const uint8_t *pk,
    int externalmu);

extern int PQCP_MLDSA_NATIVE_MLDSA65_C_verify_pre_hash_internal(
    const uint8_t *sig,
    size_t siglen,
    const uint8_t *ph,
    size_t phlen,
    const uint8_t *ctx,
    size_t ctxlen,
    const uint8_t *pk,
    int hashalg);
#endif

static char *read_line_dynamic(FILE *fp) {
    size_t cap = 1024;
    size_t len = 0;
    char *buf = malloc(cap);
    if (!buf) {
        return NULL;
    }

    int c;
    while ((c = fgetc(fp)) != EOF) {
        if (c == '\r') {
            continue;
        }
        if (c == '\n') {
            break;
        }
        if (len + 1 >= cap) {
            cap *= 2;
            char *new_buf = realloc(buf, cap);
            if (!new_buf) {
                free(buf);
                return NULL;
            }
            buf = new_buf;
        }
        buf[len++] = (char)c;
    }

    if (len == 0 && c == EOF) {
        free(buf);
        return NULL;
    }

    buf[len] = '\0';
    return buf;
}

static int hex_char_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static uint8_t *hex_decode(const char *hex, size_t *out_len) {
    if (!hex) {
        *out_len = 0;
        return NULL;
    }

    size_t slen = strlen(hex);
    if (slen % 2 != 0) {
        *out_len = 0;
        return NULL;
    }

    size_t blen = slen / 2;
    uint8_t *buf = malloc(blen == 0 ? 1 : blen);
    if (!buf) {
        *out_len = 0;
        return NULL;
    }

    for (size_t i = 0; i < blen; i++) {
        int hi = hex_char_val(hex[2 * i]);
        int lo = hex_char_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            free(buf);
            *out_len = 0;
            return NULL;
        }
        buf[i] = (uint8_t)((hi << 4) | lo);
    }

    *out_len = blen;
    return buf;
}

static int split_tsv_fields(char *line, char **fields, int max_fields) {
    int count = 0;
    char *p = line;
    while (p && count < max_fields) {
        fields[count++] = p;
        char *tab = strchr(p, '\t');
        if (tab) {
            *tab = '\0';
            p = tab + 1;
        } else {
            p = NULL;
        }
    }
    return count;
}

static int prehash_id_from_string(const char *s) {
    if (!strcmp(s, "SHA2-224")) return 1;
    if (!strcmp(s, "SHA2-256")) return 2;
    if (!strcmp(s, "SHA2-384")) return 3;
    if (!strcmp(s, "SHA2-512")) return 4;
    if (!strcmp(s, "SHA2-512/224")) return 5;
    if (!strcmp(s, "SHA2-512/256")) return 6;
    if (!strcmp(s, "SHA3-224")) return 7;
    if (!strcmp(s, "SHA3-256")) return 8;
    if (!strcmp(s, "SHA3-384")) return 9;
    if (!strcmp(s, "SHA3-512")) return 10;
    if (!strcmp(s, "SHAKE-128")) return 11;
    if (!strcmp(s, "SHAKE-256")) return 12;
    return -1;
}

/* expect column: "1" accept, "0" reject. Anything else is an input error (-1), counted as FAIL. */
static int parse_expect(const char *s) {
    if (s && strcmp(s, "1") == 0) return 1;
    if (s && strcmp(s, "0") == 0) return 0;
    return -1;
}

/* Custom RNG state for deterministic key generation */
static struct {
    const uint8_t *seed;
    size_t seed_len;
    size_t offset;
    size_t total_requested;
    bool underflow;
} g_seed_rng_state;

static void custom_seed_randombytes(uint8_t *random_array, size_t bytes_to_read) {
    g_seed_rng_state.total_requested += bytes_to_read;
    if (g_seed_rng_state.offset + bytes_to_read <= g_seed_rng_state.seed_len) {
        memcpy(random_array, g_seed_rng_state.seed + g_seed_rng_state.offset, bytes_to_read);
        g_seed_rng_state.offset += bytes_to_read;
    } else {
        size_t avail = (g_seed_rng_state.offset < g_seed_rng_state.seed_len)
                           ? (g_seed_rng_state.seed_len - g_seed_rng_state.offset)
                           : 0;
        if (avail > 0) {
            memcpy(random_array, g_seed_rng_state.seed + g_seed_rng_state.offset, avail);
            memset(random_array + avail, 0, bytes_to_read - avail);
            g_seed_rng_state.offset += avail;
        } else {
            memset(random_array, 0, bytes_to_read);
        }
        g_seed_rng_state.underflow = true;
    }
}

/* Custom RNG state for deterministic signing (all zeros) */
static struct {
    size_t total_requested;
} g_zero_rng_state;

static void custom_zero_randombytes(uint8_t *random_array, size_t bytes_to_read) {
    g_zero_rng_state.total_requested += bytes_to_read;
    memset(random_array, 0, bytes_to_read);
}

static void print_reason_suffix(const char *reason) {
    if (reason && reason[0] != '\0') {
        printf(" (%s)\n", reason);
    } else {
        printf("\n");
    }
}

/* 1. kem.keygen */
static int run_kem_keygen(const char *cases_dir, const char *lib_name) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/kem768_keygen.tsv", cases_dir);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        printf("RESULT %s kem.keygen N/A cases file missing\n", lib_name);
        return 0;
    }

    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) {
        printf("RESULT %s kem.keygen N/A algorithm not enabled\n", lib_name);
        fclose(fp);
        return 0;
    }

    char *line = NULL;
    int pass_count = 0;
    int total_count = 0;
    int fail_count = 0;

    while ((line = read_line_dynamic(fp)) != NULL) {
        if (line[0] == '#' || line[0] == '\0') {
            free(line);
            continue;
        }
        char *fields[8];
        int num_fields = split_tsv_fields(line, fields, 8);
        total_count++;
        if (num_fields < 5) {
            fail_count++;
            printf("CASE kem.keygen %s FAIL malformed row: %d fields, want 5\n", fields[0], num_fields);
            free(line);
            continue;
        }
        const char *tcid = fields[0];
        const char *d_hex = fields[1];
        const char *z_hex = fields[2];
        const char *ek_hex = fields[3];
        const char *dk_hex = fields[4];

        size_t d_len = 0, z_len = 0, exp_ek_len = 0, exp_dk_len = 0;
        uint8_t *d_bytes = hex_decode(d_hex, &d_len);
        uint8_t *z_bytes = hex_decode(z_hex, &z_len);
        uint8_t *exp_ek = hex_decode(ek_hex, &exp_ek_len);
        uint8_t *exp_dk = hex_decode(dk_hex, &exp_dk_len);

        bool ok = false;
        const char *msg = "FAIL parsing failed";

        if (d_bytes && z_bytes && exp_ek && exp_dk && d_len == 32 && z_len == 32 &&
            exp_ek_len == kem->length_public_key && exp_dk_len == kem->length_secret_key) {
            uint8_t seed[64];
            memcpy(seed, d_bytes, 32);
            memcpy(seed + 32, z_bytes, 32);

            uint8_t *pk_out = malloc(kem->length_public_key);
            uint8_t *sk_out = malloc(kem->length_secret_key);

            if (pk_out && sk_out) {
                OQS_STATUS rc = OQS_KEM_keypair_derand(kem, pk_out, sk_out, seed);
                if (rc == OQS_SUCCESS) {
                    bool pk_match = (memcmp(pk_out, exp_ek, kem->length_public_key) == 0);
                    bool sk_match = (memcmp(sk_out, exp_dk, kem->length_secret_key) == 0);
                    if (pk_match && sk_match) {
                        ok = true;
                        msg = "PASS ek 1184B match dk 2400B match";
                    } else if (!pk_match) {
                        msg = "FAIL ek mismatch";
                    } else {
                        msg = "FAIL dk mismatch";
                    }
                } else {
                    msg = "FAIL OQS_KEM_keypair_derand failed";
                }
            } else {
                msg = "FAIL memory allocation failed";
            }
            free(pk_out);
            free(sk_out);
        }

        if (ok) {
            pass_count++;
            printf("CASE kem.keygen %s %s\n", tcid, msg);
        } else {
            fail_count++;
            printf("CASE kem.keygen %s %s\n", tcid, msg);
        }

        free(d_bytes);
        free(z_bytes);
        free(exp_ek);
        free(exp_dk);
        free(line);
    }

    fclose(fp);
    OQS_KEM_free(kem);
    printf("RESULT %s kem.keygen %d/%d\n", lib_name, pass_count, total_count);
    return fail_count;
}

/* 2. kem.encap */
static int run_kem_encap(const char *cases_dir, const char *lib_name) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/kem768_encap.tsv", cases_dir);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        printf("RESULT %s kem.encap N/A cases file missing\n", lib_name);
        return 0;
    }

    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) {
        printf("RESULT %s kem.encap N/A algorithm not enabled\n", lib_name);
        fclose(fp);
        return 0;
    }

    char *line = NULL;
    int pass_count = 0;
    int total_count = 0;
    int fail_count = 0;

    while ((line = read_line_dynamic(fp)) != NULL) {
        if (line[0] == '#' || line[0] == '\0') {
            free(line);
            continue;
        }
        char *fields[8];
        int num_fields = split_tsv_fields(line, fields, 8);
        total_count++;
        if (num_fields < 5) {
            fail_count++;
            printf("CASE kem.encap %s FAIL malformed row: %d fields, want 5\n", fields[0], num_fields);
            free(line);
            continue;
        }
        const char *tcid = fields[0];
        const char *ek_hex = fields[1];
        const char *m_hex = fields[2];
        const char *c_hex = fields[3];
        const char *k_hex = fields[4];

        size_t ek_len = 0, m_len = 0, exp_c_len = 0, exp_k_len = 0;
        uint8_t *ek_bytes = hex_decode(ek_hex, &ek_len);
        uint8_t *m_bytes = hex_decode(m_hex, &m_len);
        uint8_t *exp_c = hex_decode(c_hex, &exp_c_len);
        uint8_t *exp_k = hex_decode(k_hex, &exp_k_len);

        bool ok = false;
        const char *msg = "FAIL parsing failed";

        if (ek_bytes && m_bytes && exp_c && exp_k && m_len == 32 &&
            ek_len == kem->length_public_key && exp_c_len == kem->length_ciphertext &&
            exp_k_len == kem->length_shared_secret) {
            uint8_t *ct_out = malloc(kem->length_ciphertext);
            uint8_t *ss_out = malloc(kem->length_shared_secret);

            if (ct_out && ss_out) {
                OQS_STATUS rc = OQS_KEM_encaps_derand(kem, ct_out, ss_out, ek_bytes, m_bytes);
                if (rc == OQS_SUCCESS) {
                    bool c_match = (memcmp(ct_out, exp_c, kem->length_ciphertext) == 0);
                    bool k_match = (memcmp(ss_out, exp_k, kem->length_shared_secret) == 0);
                    if (c_match && k_match) {
                        ok = true;
                        msg = "PASS c 1088B match K 32B match";
                    } else if (!c_match) {
                        msg = "FAIL c mismatch";
                    } else {
                        msg = "FAIL K mismatch";
                    }
                } else {
                    msg = "FAIL OQS_KEM_encaps_derand failed";
                }
            } else {
                msg = "FAIL memory allocation failed";
            }
            free(ct_out);
            free(ss_out);
        }

        if (ok) {
            pass_count++;
            printf("CASE kem.encap %s %s\n", tcid, msg);
        } else {
            fail_count++;
            printf("CASE kem.encap %s %s\n", tcid, msg);
        }

        free(ek_bytes);
        free(m_bytes);
        free(exp_c);
        free(exp_k);
        free(line);
    }

    fclose(fp);
    OQS_KEM_free(kem);
    printf("RESULT %s kem.encap %d/%d\n", lib_name, pass_count, total_count);
    return fail_count;
}

/* 3. kem.decap */
static int run_kem_decap(const char *cases_dir, const char *lib_name) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/kem768_decap.tsv", cases_dir);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        printf("RESULT %s kem.decap N/A cases file missing\n", lib_name);
        return 0;
    }

    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) {
        printf("RESULT %s kem.decap N/A algorithm not enabled\n", lib_name);
        fclose(fp);
        return 0;
    }

    char *line = NULL;
    int pass_count = 0;
    int total_count = 0;
    int fail_count = 0;

    while ((line = read_line_dynamic(fp)) != NULL) {
        if (line[0] == '#' || line[0] == '\0') {
            free(line);
            continue;
        }
        char *fields[8];
        int num_fields = split_tsv_fields(line, fields, 8);
        total_count++;
        if (num_fields < 4) {
            fail_count++;
            printf("CASE kem.decap %s FAIL malformed row: %d fields, want 4\n", fields[0], num_fields);
            free(line);
            continue;
        }
        const char *tcid = fields[0];
        const char *dk_hex = fields[1];
        const char *c_hex = fields[2];
        const char *k_hex = fields[3];
        const char *reason = (num_fields >= 5) ? fields[4] : "";

        size_t dk_len = 0, c_len = 0, exp_k_len = 0;
        uint8_t *dk_bytes = hex_decode(dk_hex, &dk_len);
        uint8_t *c_bytes = hex_decode(c_hex, &c_len);
        uint8_t *exp_k = hex_decode(k_hex, &exp_k_len);

        bool ok = false;
        const char *msg = "FAIL parsing failed";

        if (dk_bytes && c_bytes && exp_k && dk_len == kem->length_secret_key &&
            c_len == kem->length_ciphertext && exp_k_len == kem->length_shared_secret) {
            uint8_t *ss_out = malloc(kem->length_shared_secret);
            if (ss_out) {
                OQS_STATUS rc = OQS_KEM_decaps(kem, ss_out, c_bytes, dk_bytes);
                if (rc == OQS_SUCCESS) {
                    if (memcmp(ss_out, exp_k, kem->length_shared_secret) == 0) {
                        ok = true;
                        msg = "PASS K 32B match";
                    } else {
                        msg = "FAIL K mismatch";
                    }
                } else {
                    msg = "FAIL OQS_KEM_decaps failed";
                }
            } else {
                msg = "FAIL memory allocation failed";
            }
            free(ss_out);
        }

        if (ok) {
            pass_count++;
            printf("CASE kem.decap %s %s", tcid, msg);
            print_reason_suffix(reason);
        } else {
            fail_count++;
            printf("CASE kem.decap %s %s", tcid, msg);
            print_reason_suffix(reason);
        }

        free(dk_bytes);
        free(c_bytes);
        free(exp_k);
        free(line);
    }

    fclose(fp);
    OQS_KEM_free(kem);
    printf("RESULT %s kem.decap %d/%d\n", lib_name, pass_count, total_count);
    return fail_count;
}

/* 4. kem.ekcheck */
static int run_kem_ekcheck(const char *cases_dir, const char *lib_name) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/kem768_ekcheck.tsv", cases_dir);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        printf("RESULT %s kem.ekcheck N/A cases file missing\n", lib_name);
        return 0;
    }

    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) {
        printf("RESULT %s kem.ekcheck N/A algorithm not enabled\n", lib_name);
        fclose(fp);
        return 0;
    }

    char *line = NULL;
    int pass_count = 0;
    int total_count = 0;
    int fail_count = 0;

    uint8_t dummy_seed[32];
    memset(dummy_seed, 0, sizeof(dummy_seed));

    while ((line = read_line_dynamic(fp)) != NULL) {
        if (line[0] == '#' || line[0] == '\0') {
            free(line);
            continue;
        }
        char *fields[8];
        int num_fields = split_tsv_fields(line, fields, 8);
        total_count++;
        if (num_fields < 3) {
            fail_count++;
            printf("CASE kem.ekcheck %s FAIL malformed row: %d fields, want 3\n", fields[0], num_fields);
            free(line);
            continue;
        }
        const char *tcid = fields[0];
        const char *ek_hex = fields[1];
        const char *expect_str = fields[2];
        const char *reason = (num_fields >= 4) ? fields[3] : "";

        int expected_val = parse_expect(expect_str);
        size_t ek_len = 0;
        uint8_t *ek_bytes = hex_decode(ek_hex, &ek_len);

        int actual_val = 0;
        bool input_ok = true;
        if (ek_bytes && ek_len == kem->length_public_key) {
            uint8_t *ct_out = malloc(kem->length_ciphertext);
            uint8_t *ss_out = malloc(kem->length_shared_secret);
            if (ct_out && ss_out) {
                OQS_STATUS rc = OQS_KEM_encaps_derand(kem, ct_out, ss_out, ek_bytes, dummy_seed);
                actual_val = (rc == OQS_SUCCESS) ? 1 : 0;
            }
            free(ct_out);
            free(ss_out);
        } else {
            input_ok = false;
        }

        bool ok = input_ok && expected_val >= 0 && (actual_val == expected_val);
        const char *exp_txt = (expected_val == 1) ? "accept" : (expected_val == 0) ? "reject" : "invalid";
        const char *act_txt = !input_ok ? "input-error" : (actual_val == 1) ? "accept" : "reject";

        if (ok) {
            pass_count++;
            printf("CASE kem.ekcheck %s PASS expected=%s actual=%s", tcid, exp_txt, act_txt);
            print_reason_suffix(reason);
        } else {
            fail_count++;
            printf("CASE kem.ekcheck %s FAIL expected=%s actual=%s", tcid, exp_txt, act_txt);
            print_reason_suffix(reason);
        }

        free(ek_bytes);
        free(line);
    }

    fclose(fp);
    OQS_KEM_free(kem);
    printf("RESULT %s kem.ekcheck %d/%d\n", lib_name, pass_count, total_count);
    return fail_count;
}

/* 5. kem.dkcheck */
static int run_kem_dkcheck(const char *cases_dir, const char *lib_name) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/kem768_dkcheck.tsv", cases_dir);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        printf("RESULT %s kem.dkcheck N/A cases file missing\n", lib_name);
        return 0;
    }

    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) {
        printf("RESULT %s kem.dkcheck N/A algorithm not enabled\n", lib_name);
        fclose(fp);
        return 0;
    }

    char *line = NULL;
    int pass_count = 0;
    int total_count = 0;
    int fail_count = 0;

    uint8_t *dummy_ct = calloc(1, kem->length_ciphertext);

    while ((line = read_line_dynamic(fp)) != NULL) {
        if (line[0] == '#' || line[0] == '\0') {
            free(line);
            continue;
        }
        char *fields[8];
        int num_fields = split_tsv_fields(line, fields, 8);
        total_count++;
        if (num_fields < 3) {
            fail_count++;
            printf("CASE kem.dkcheck %s FAIL malformed row: %d fields, want 3\n", fields[0], num_fields);
            free(line);
            continue;
        }
        const char *tcid = fields[0];
        const char *dk_hex = fields[1];
        const char *expect_str = fields[2];
        const char *reason = (num_fields >= 4) ? fields[3] : "";

        int expected_val = parse_expect(expect_str);
        size_t dk_len = 0;
        uint8_t *dk_bytes = hex_decode(dk_hex, &dk_len);

        int actual_val = 0;
        bool input_ok = true;
        if (dk_bytes && dk_len == kem->length_secret_key && dummy_ct) {
            uint8_t *ss_out = malloc(kem->length_shared_secret);
            if (ss_out) {
                OQS_STATUS rc = OQS_KEM_decaps(kem, ss_out, dummy_ct, dk_bytes);
                actual_val = (rc == OQS_SUCCESS) ? 1 : 0;
            }
            free(ss_out);
        } else {
            input_ok = false;
        }

        bool ok = input_ok && expected_val >= 0 && (actual_val == expected_val);
        const char *exp_txt = (expected_val == 1) ? "accept" : (expected_val == 0) ? "reject" : "invalid";
        const char *act_txt = !input_ok ? "input-error" : (actual_val == 1) ? "accept" : "reject";

        if (ok) {
            pass_count++;
            printf("CASE kem.dkcheck %s PASS expected=%s actual=%s", tcid, exp_txt, act_txt);
            print_reason_suffix(reason);
        } else {
            fail_count++;
            printf("CASE kem.dkcheck %s FAIL expected=%s actual=%s", tcid, exp_txt, act_txt);
            print_reason_suffix(reason);
        }

        free(dk_bytes);
        free(line);
    }

    free(dummy_ct);
    fclose(fp);
    OQS_KEM_free(kem);
    printf("RESULT %s kem.dkcheck %d/%d\n", lib_name, pass_count, total_count);
    return fail_count;
}

/* 6. dsa.keygen */
static int run_dsa_keygen(const char *cases_dir, const char *lib_name) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/dsa65_keygen.tsv", cases_dir);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        printf("RESULT %s dsa.keygen N/A cases file missing\n", lib_name);
        return 0;
    }

    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig) {
        printf("RESULT %s dsa.keygen N/A algorithm not enabled\n", lib_name);
        fclose(fp);
        return 0;
    }

    char *line = NULL;
    int pass_count = 0;
    int total_count = 0;
    int fail_count = 0;

    while ((line = read_line_dynamic(fp)) != NULL) {
        if (line[0] == '#' || line[0] == '\0') {
            free(line);
            continue;
        }
        char *fields[8];
        int num_fields = split_tsv_fields(line, fields, 8);
        total_count++;
        if (num_fields < 4) {
            fail_count++;
            printf("CASE dsa.keygen %s FAIL malformed row: %d fields, want 4\n", fields[0], num_fields);
            free(line);
            continue;
        }
        const char *tcid = fields[0];
        const char *seed_hex = fields[1];
        const char *pk_hex = fields[2];
        const char *sk_hex = fields[3];

        size_t seed_len = 0, exp_pk_len = 0, exp_sk_len = 0;
        uint8_t *seed_bytes = hex_decode(seed_hex, &seed_len);
        uint8_t *exp_pk = hex_decode(pk_hex, &exp_pk_len);
        uint8_t *exp_sk = hex_decode(sk_hex, &exp_sk_len);

        bool ok = false;
        const char *msg = "FAIL parsing failed";

        if (seed_bytes && exp_pk && exp_sk && seed_len == 32 &&
            exp_pk_len == sig->length_public_key && exp_sk_len == sig->length_secret_key) {
            uint8_t *pk_out = malloc(sig->length_public_key);
            uint8_t *sk_out = malloc(sig->length_secret_key);

            if (pk_out && sk_out) {
                g_seed_rng_state.seed = seed_bytes;
                g_seed_rng_state.seed_len = seed_len;
                g_seed_rng_state.offset = 0;
                g_seed_rng_state.total_requested = 0;
                g_seed_rng_state.underflow = false;

                OQS_randombytes_custom_algorithm(&custom_seed_randombytes);
                OQS_STATUS rc = OQS_SIG_keypair(sig, pk_out, sk_out);
                OQS_randombytes_switch_algorithm(OQS_RAND_alg_system);

                if (rc == OQS_SUCCESS) {
                    if (g_seed_rng_state.underflow || g_seed_rng_state.offset != seed_len ||
                        g_seed_rng_state.total_requested != 32) {
                        msg = "FAIL RNG byte request mismatch";
                    } else {
                        bool pk_match = (memcmp(pk_out, exp_pk, sig->length_public_key) == 0);
                        bool sk_match = (memcmp(sk_out, exp_sk, sig->length_secret_key) == 0);
                        if (pk_match && sk_match) {
                            ok = true;
                            msg = "PASS pk 1952B match sk 4032B match";
                        } else if (!pk_match) {
                            msg = "FAIL pk mismatch";
                        } else {
                            msg = "FAIL sk mismatch";
                        }
                    }
                } else {
                    msg = "FAIL OQS_SIG_keypair failed";
                }
            } else {
                msg = "FAIL memory allocation failed";
            }
            free(pk_out);
            free(sk_out);
        }

        if (ok) {
            pass_count++;
            printf("CASE dsa.keygen %s %s\n", tcid, msg);
        } else {
            fail_count++;
            printf("CASE dsa.keygen %s %s\n", tcid, msg);
        }

        free(seed_bytes);
        free(exp_pk);
        free(exp_sk);
        free(line);
    }

    fclose(fp);
    OQS_SIG_free(sig);
    printf("RESULT %s dsa.keygen %d/%d\n", lib_name, pass_count, total_count);
    return fail_count;
}

/* 7. dsa.sigver.pure */
static int run_dsa_sigver_pure(const char *cases_dir, const char *lib_name) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/dsa65_sigver_pure.tsv", cases_dir);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        printf("RESULT %s dsa.sigver.pure N/A cases file missing\n", lib_name);
        return 0;
    }

    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig) {
        printf("RESULT %s dsa.sigver.pure N/A algorithm not enabled\n", lib_name);
        fclose(fp);
        return 0;
    }

    char *line = NULL;
    int pass_count = 0;
    int total_count = 0;
    int fail_count = 0;

    while ((line = read_line_dynamic(fp)) != NULL) {
        if (line[0] == '#' || line[0] == '\0') {
            free(line);
            continue;
        }
        char *fields[8];
        int num_fields = split_tsv_fields(line, fields, 8);
        total_count++;
        if (num_fields < 6) {
            fail_count++;
            printf("CASE dsa.sigver.pure %s FAIL malformed row: %d fields, want 6\n", fields[0], num_fields);
            free(line);
            continue;
        }
        const char *tcid = fields[0];
        const char *pk_hex = fields[1];
        const char *msg_hex = fields[2];
        const char *ctx_hex = fields[3];
        const char *sig_hex = fields[4];
        const char *expect_str = fields[5];
        const char *reason = (num_fields >= 7) ? fields[6] : "";

        int expected_val = parse_expect(expect_str);
        size_t pk_len = 0, msg_len = 0, ctx_len = 0, sig_len = 0;
        uint8_t *pk_bytes = hex_decode(pk_hex, &pk_len);
        uint8_t *msg_bytes = hex_decode(msg_hex, &msg_len);
        uint8_t *ctx_bytes = hex_decode(ctx_hex, &ctx_len);
        uint8_t *sig_bytes = hex_decode(sig_hex, &sig_len);

        int actual_val = 0;
        bool input_ok = true;
        if (pk_bytes && msg_bytes && ctx_bytes && sig_bytes && pk_len == sig->length_public_key &&
            sig_len == sig->length_signature) {
            OQS_STATUS rc = OQS_SIG_verify_with_ctx_str(
                sig, msg_bytes, msg_len, sig_bytes, sig_len, ctx_bytes, ctx_len, pk_bytes);
            actual_val = (rc == OQS_SUCCESS) ? 1 : 0;
        } else {
            input_ok = false;
        }

        bool ok = input_ok && expected_val >= 0 && (actual_val == expected_val);
        const char *exp_txt = (expected_val == 1) ? "accept" : (expected_val == 0) ? "reject" : "invalid";
        const char *act_txt = !input_ok ? "input-error" : (actual_val == 1) ? "accept" : "reject";

        if (ok) {
            pass_count++;
            printf("CASE dsa.sigver.pure %s PASS expected=%s actual=%s ctx=%zuB",
                   tcid, exp_txt, act_txt, ctx_len);
            print_reason_suffix(reason);
        } else {
            fail_count++;
            printf("CASE dsa.sigver.pure %s FAIL expected=%s actual=%s ctx=%zuB",
                   tcid, exp_txt, act_txt, ctx_len);
            print_reason_suffix(reason);
        }

        free(pk_bytes);
        free(msg_bytes);
        free(ctx_bytes);
        free(sig_bytes);
        free(line);
    }

    fclose(fp);
    OQS_SIG_free(sig);
    printf("RESULT %s dsa.sigver.pure %d/%d\n", lib_name, pass_count, total_count);
    return fail_count;
}

/* 8. dsa.sigver.prehash */
static int run_dsa_sigver_prehash(const char *cases_dir, const char *lib_name) {
    char ph_path[1024];
    snprintf(ph_path, sizeof(ph_path), "%s/dsa65_sigver_prehash_ph.tsv", cases_dir);
    FILE *fp = fopen(ph_path, "r");

    if (!fp) {
        /* If prehash_ph file is missing, read original file if present and output N/A for each case */
        char orig_path[1024];
        snprintf(orig_path, sizeof(orig_path), "%s/dsa65_sigver_prehash.tsv", cases_dir);
        FILE *orig_fp = fopen(orig_path, "r");
        if (orig_fp) {
            char *line = NULL;
            while ((line = read_line_dynamic(orig_fp)) != NULL) {
                if (line[0] == '#' || line[0] == '\0') {
                    free(line);
                    continue;
                }
                char *fields[8];
                int num_fields = split_tsv_fields(line, fields, 8);
                if (num_fields >= 1) {
                    printf("CASE dsa.sigver.prehash %s N/A PH(M) input file missing; liboqs has no public HashML-DSA API\n", fields[0]);
                }
                free(line);
            }
            fclose(orig_fp);
        }
        printf("RESULT %s dsa.sigver.prehash N/A PH(M) input file missing; liboqs has no public HashML-DSA API\n", lib_name);
        return 0;
    }

    printf("# dsa.sigver.prehash: PH(M) computed on the host by python3 hashlib (as liboqs tests/test_acvp_vectors.py does); the target runs HashML-DSA verify_internal\n");

    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig) {
        printf("RESULT %s dsa.sigver.prehash N/A algorithm not enabled\n", lib_name);
        fclose(fp);
        return 0;
    }

    char *line = NULL;
    int pass_count = 0;
    int total_count = 0;
    int fail_count = 0;

    while ((line = read_line_dynamic(fp)) != NULL) {
        if (line[0] == '#' || line[0] == '\0') {
            free(line);
            continue;
        }
        char *fields[9];
        int num_fields = split_tsv_fields(line, fields, 9);
        total_count++;
        if (num_fields < 7) {
            fail_count++;
            printf("CASE dsa.sigver.prehash %s FAIL malformed row: %d fields, want 7\n", fields[0], num_fields);
            free(line);
            continue;
        }
        const char *tcid = fields[0];
        const char *pk_hex = fields[1];
        const char *ph_hex = fields[2];
        const char *ctx_hex = fields[3];
        const char *hash_alg = fields[4];
        const char *sig_hex = fields[5];
        const char *expect_str = fields[6];
        const char *reason = (num_fields >= 8) ? fields[7] : "";

        int expected_val = parse_expect(expect_str);
        int hashalg_id = prehash_id_from_string(hash_alg);

        size_t pk_len = 0, ph_len = 0, ctx_len = 0, sig_len = 0;
        uint8_t *pk_bytes = hex_decode(pk_hex, &pk_len);
        uint8_t *ph_bytes = hex_decode(ph_hex, &ph_len);
        uint8_t *ctx_bytes = hex_decode(ctx_hex, &ctx_len);
        uint8_t *sig_bytes = hex_decode(sig_hex, &sig_len);

        int actual_val = 0;
        bool input_ok = true;

#ifdef OQS_ENABLE_SIG_ml_dsa_65
        if (pk_bytes && ph_bytes && ctx_bytes && sig_bytes && hashalg_id >= 1 && hashalg_id <= 12 &&
            pk_len == sig->length_public_key && sig_len == sig->length_signature && ph_len > 0) {
            int rc = PQCP_MLDSA_NATIVE_MLDSA65_C_verify_pre_hash_internal(
                sig_bytes, sig_len, ph_bytes, ph_len, ctx_bytes, ctx_len, pk_bytes, hashalg_id);
            actual_val = (rc == 0) ? 1 : 0;
        } else {
            input_ok = false;
        }
#else
        actual_val = 0;
#endif

        bool ok = input_ok && expected_val >= 0 && (actual_val == expected_val);
        const char *exp_txt = (expected_val == 1) ? "accept" : (expected_val == 0) ? "reject" : "invalid";
        const char *act_txt = !input_ok ? "input-error" : (actual_val == 1) ? "accept" : "reject";

        if (ok) {
            pass_count++;
            printf("CASE dsa.sigver.prehash %s PASS expected=%s actual=%s hashAlg=%s",
                   tcid, exp_txt, act_txt, hash_alg);
            print_reason_suffix(reason);
        } else {
            fail_count++;
            printf("CASE dsa.sigver.prehash %s FAIL expected=%s actual=%s hashAlg=%s",
                   tcid, exp_txt, act_txt, hash_alg);
            print_reason_suffix(reason);
        }

        free(pk_bytes);
        free(ph_bytes);
        free(ctx_bytes);
        free(sig_bytes);
        free(line);
    }

    fclose(fp);
    OQS_SIG_free(sig);
    printf("RESULT %s dsa.sigver.prehash %d/%d\n", lib_name, pass_count, total_count);
    return fail_count;
}

/* 9. dsa.sigver.internal */
static int run_dsa_sigver_internal(const char *cases_dir, const char *lib_name) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/dsa65_sigver_internal.tsv", cases_dir);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        printf("RESULT %s dsa.sigver.internal N/A cases file missing\n", lib_name);
        return 0;
    }

    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig) {
        printf("RESULT %s dsa.sigver.internal N/A algorithm not enabled\n", lib_name);
        fclose(fp);
        return 0;
    }

    char *line = NULL;
    int pass_count = 0;
    int total_count = 0;
    int fail_count = 0;

    while ((line = read_line_dynamic(fp)) != NULL) {
        if (line[0] == '#' || line[0] == '\0') {
            free(line);
            continue;
        }
        char *fields[8];
        int num_fields = split_tsv_fields(line, fields, 8);
        total_count++;
        if (num_fields < 5) {
            fail_count++;
            printf("CASE dsa.sigver.internal %s FAIL malformed row: %d fields, want 5\n", fields[0], num_fields);
            free(line);
            continue;
        }
        const char *tcid = fields[0];
        const char *pk_hex = fields[1];
        const char *msg_hex = fields[2];
        const char *sig_hex = fields[3];
        const char *expect_str = fields[4];
        const char *reason = (num_fields >= 6) ? fields[5] : "";

        int expected_val = parse_expect(expect_str);
        size_t pk_len = 0, msg_len = 0, sig_len = 0;
        uint8_t *pk_bytes = hex_decode(pk_hex, &pk_len);
        uint8_t *msg_bytes = hex_decode(msg_hex, &msg_len);
        uint8_t *sig_bytes = hex_decode(sig_hex, &sig_len);

        int actual_val = 0;
        bool input_ok = true;

#ifdef OQS_ENABLE_SIG_ml_dsa_65
        if (pk_bytes && msg_bytes && sig_bytes && pk_len == sig->length_public_key &&
            sig_len == sig->length_signature) {
            int rc = PQCP_MLDSA_NATIVE_MLDSA65_C_verify_internal(
                sig_bytes, sig_len, msg_bytes, msg_len, NULL, 0, pk_bytes, 0);
            actual_val = (rc == 0) ? 1 : 0;
        } else {
            input_ok = false;
        }
#else
        actual_val = 0;
#endif

        bool ok = input_ok && expected_val >= 0 && (actual_val == expected_val);
        const char *exp_txt = (expected_val == 1) ? "accept" : (expected_val == 0) ? "reject" : "invalid";
        const char *act_txt = !input_ok ? "input-error" : (actual_val == 1) ? "accept" : "reject";

        if (ok) {
            pass_count++;
            printf("CASE dsa.sigver.internal %s PASS expected=%s actual=%s",
                   tcid, exp_txt, act_txt);
            print_reason_suffix(reason);
        } else {
            fail_count++;
            printf("CASE dsa.sigver.internal %s FAIL expected=%s actual=%s",
                   tcid, exp_txt, act_txt);
            print_reason_suffix(reason);
        }

        free(pk_bytes);
        free(msg_bytes);
        free(sig_bytes);
        free(line);
    }

    fclose(fp);
    OQS_SIG_free(sig);
    printf("RESULT %s dsa.sigver.internal %d/%d\n", lib_name, pass_count, total_count);
    return fail_count;
}

/* 10. dsa.sigver.mu */
static int run_dsa_sigver_mu(const char *cases_dir, const char *lib_name) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/dsa65_sigver_mu.tsv", cases_dir);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        printf("RESULT %s dsa.sigver.mu N/A cases file missing\n", lib_name);
        return 0;
    }

    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig) {
        printf("RESULT %s dsa.sigver.mu N/A algorithm not enabled\n", lib_name);
        fclose(fp);
        return 0;
    }

    char *line = NULL;
    int pass_count = 0;
    int total_count = 0;
    int fail_count = 0;

    while ((line = read_line_dynamic(fp)) != NULL) {
        if (line[0] == '#' || line[0] == '\0') {
            free(line);
            continue;
        }
        char *fields[8];
        int num_fields = split_tsv_fields(line, fields, 8);
        total_count++;
        if (num_fields < 5) {
            fail_count++;
            printf("CASE dsa.sigver.mu %s FAIL malformed row: %d fields, want 5\n", fields[0], num_fields);
            free(line);
            continue;
        }
        const char *tcid = fields[0];
        const char *pk_hex = fields[1];
        const char *mu_hex = fields[2];
        const char *sig_hex = fields[3];
        const char *expect_str = fields[4];
        const char *reason = (num_fields >= 6) ? fields[5] : "";

        int expected_val = parse_expect(expect_str);
        size_t pk_len = 0, mu_len = 0, sig_len = 0;
        uint8_t *pk_bytes = hex_decode(pk_hex, &pk_len);
        uint8_t *mu_bytes = hex_decode(mu_hex, &mu_len);
        uint8_t *sig_bytes = hex_decode(sig_hex, &sig_len);

        int actual_val = 0;
        bool input_ok = true;

#ifdef OQS_ENABLE_SIG_ml_dsa_65
        if (pk_bytes && mu_bytes && sig_bytes && pk_len == sig->length_public_key &&
            sig_len == sig->length_signature && mu_len == 64) {
            int rc = PQCP_MLDSA_NATIVE_MLDSA65_C_verify_internal(
                sig_bytes, sig_len, mu_bytes, 64, NULL, 0, pk_bytes, 1);
            actual_val = (rc == 0) ? 1 : 0;
        } else {
            input_ok = false;
        }
#else
        actual_val = 0;
#endif

        bool ok = input_ok && expected_val >= 0 && (actual_val == expected_val);
        const char *exp_txt = (expected_val == 1) ? "accept" : (expected_val == 0) ? "reject" : "invalid";
        const char *act_txt = !input_ok ? "input-error" : (actual_val == 1) ? "accept" : "reject";

        if (ok) {
            pass_count++;
            printf("CASE dsa.sigver.mu %s PASS expected=%s actual=%s",
                   tcid, exp_txt, act_txt);
            print_reason_suffix(reason);
        } else {
            fail_count++;
            printf("CASE dsa.sigver.mu %s FAIL expected=%s actual=%s",
                   tcid, exp_txt, act_txt);
            print_reason_suffix(reason);
        }

        free(pk_bytes);
        free(mu_bytes);
        free(sig_bytes);
        free(line);
    }

    fclose(fp);
    OQS_SIG_free(sig);
    printf("RESULT %s dsa.sigver.mu %d/%d\n", lib_name, pass_count, total_count);
    return fail_count;
}

/* 11. dsa.siggen.det */
static int run_dsa_siggen_det(const char *cases_dir, const char *lib_name) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/dsa65_siggen_det.tsv", cases_dir);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        printf("RESULT %s dsa.siggen.det N/A cases file missing\n", lib_name);
        return 0;
    }

    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig) {
        printf("RESULT %s dsa.siggen.det N/A algorithm not enabled\n", lib_name);
        fclose(fp);
        return 0;
    }

    char *line = NULL;
    int pass_count = 0;
    int total_count = 0;
    int fail_count = 0;

    while ((line = read_line_dynamic(fp)) != NULL) {
        if (line[0] == '#' || line[0] == '\0') {
            free(line);
            continue;
        }
        char *fields[8];
        int num_fields = split_tsv_fields(line, fields, 8);
        total_count++;
        if (num_fields < 5) {
            fail_count++;
            printf("CASE dsa.siggen.det %s FAIL malformed row: %d fields, want 5\n", fields[0], num_fields);
            free(line);
            continue;
        }
        const char *tcid = fields[0];
        const char *sk_hex = fields[1];
        const char *msg_hex = fields[2];
        const char *ctx_hex = fields[3];
        const char *sig_hex = fields[4];

        size_t sk_len = 0, msg_len = 0, ctx_len = 0, exp_sig_len = 0;
        uint8_t *sk_bytes = hex_decode(sk_hex, &sk_len);
        uint8_t *msg_bytes = hex_decode(msg_hex, &msg_len);
        uint8_t *ctx_bytes = hex_decode(ctx_hex, &ctx_len);
        uint8_t *exp_sig = hex_decode(sig_hex, &exp_sig_len);

        bool ok = false;
        const char *msg = "FAIL parsing failed";

        if (sk_bytes && msg_bytes && ctx_bytes && exp_sig && sk_len == sig->length_secret_key &&
            exp_sig_len == sig->length_signature) {
            uint8_t *sig_out = malloc(sig->length_signature);
            size_t sig_out_len = sig->length_signature;

            if (sig_out) {
                g_zero_rng_state.total_requested = 0;
                OQS_randombytes_custom_algorithm(&custom_zero_randombytes);
                OQS_STATUS rc = OQS_SIG_sign_with_ctx_str(
                    sig, sig_out, &sig_out_len, msg_bytes, msg_len, ctx_bytes, ctx_len, sk_bytes);
                OQS_randombytes_switch_algorithm(OQS_RAND_alg_system);

                if (rc == OQS_SUCCESS && sig_out_len == sig->length_signature) {
                    if (g_zero_rng_state.total_requested != 32) {
                        msg = "FAIL zero RNG byte request mismatch";
                    } else if (memcmp(sig_out, exp_sig, sig->length_signature) == 0) {
                        ok = true;
                        msg = "PASS sig 3309B match";
                    } else {
                        msg = "FAIL sig mismatch";
                    }
                } else {
                    msg = "FAIL OQS_SIG_sign_with_ctx_str failed";
                }
            } else {
                msg = "FAIL memory allocation failed";
            }
            free(sig_out);
        }

        if (ok) {
            pass_count++;
            printf("CASE dsa.siggen.det %s %s\n", tcid, msg);
        } else {
            fail_count++;
            printf("CASE dsa.siggen.det %s %s\n", tcid, msg);
        }

        free(sk_bytes);
        free(msg_bytes);
        free(ctx_bytes);
        free(exp_sig);
        free(line);
    }

    fclose(fp);
    OQS_SIG_free(sig);
    printf("RESULT %s dsa.siggen.det %d/%d\n", lib_name, pass_count, total_count);
    return fail_count;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <cases_dir>\n", argv[0]);
        return 1;
    }

    const char *cases_dir = argv[1];
    struct stat st;
    if (stat(cases_dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "cases directory not found: %s\n", cases_dir);
        return 2;
    }
    char lib_name[64];
    snprintf(lib_name, sizeof(lib_name), "liboqs-%s", OQS_VERSION_TEXT);

    printf("# acvp_oqs %s ML-KEM-768 ML-DSA-65 cases=%s\n", lib_name, cases_dir);

    OQS_init();

    int total_failures = 0;
    total_failures += run_kem_keygen(cases_dir, lib_name);
    total_failures += run_kem_encap(cases_dir, lib_name);
    total_failures += run_kem_decap(cases_dir, lib_name);
    total_failures += run_kem_ekcheck(cases_dir, lib_name);
    total_failures += run_kem_dkcheck(cases_dir, lib_name);
    total_failures += run_dsa_keygen(cases_dir, lib_name);
    total_failures += run_dsa_sigver_pure(cases_dir, lib_name);
    total_failures += run_dsa_sigver_prehash(cases_dir, lib_name);
    total_failures += run_dsa_sigver_internal(cases_dir, lib_name);
    total_failures += run_dsa_sigver_mu(cases_dir, lib_name);
    total_failures += run_dsa_siggen_det(cases_dir, lib_name);

    OQS_destroy();

    return (total_failures > 0) ? 1 : 0;
}
