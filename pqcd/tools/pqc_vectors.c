/*
 * pqc-vectors: answer checks through the service path (pqc_backend), not through liboqs.
 *
 *   pqc-vectors acvp-sigver -b <backend spec> [-l label] <dsa65_sigver_pure.tsv>
 *       ACVP-Server ML-DSA-65 sigVer cases (external interface: pure ML-DSA with a context string),
 *       TSV columns tcId pk msg ctx sig expect [reason] as written by the kit extract.py.
 *       Prints the same line format as conformance/acvp/acvp_oqs:
 *         CASE dsa.sigver.pure <tcId> PASS|FAIL expected=accept|reject actual=accept|reject|error(<rc>) ctx=<n>B
 *         RESULT <label> dsa.sigver.pure <pass>/<total>
 *       Exit 0 when every row passed, 1 otherwise. A mutated copy of the cases (expectations flipped)
 *       must give PASS 0.
 *
 *   pqc-vectors ietf -b <backend spec> <ietf-cases.tsv> <cases dir>
 *       IETF-Hackathon pqc-certificates ML-DSA self-signed certificates split by conformance/ietf/split.py.
 *       For every TSV row (columns impl, level, ..., parse) reads <cases dir>/<impl>/<level>/
 *       {tbs.bin,sig.bin,pk.raw,tamper-sig.bin,tamper-tbs.bin} and prints one TSV line:
 *         impl level backend verdict tamper_sig tamper_tbs note
 *       verdict values: pass, fail, error. A row whose split parse was not "ok" is reported as fail
 *       (the split counts a parse failure as a failure). Exit 0 when every row was read.
 *
 *   pqc-vectors stats -b <backend spec>
 *       Prints the service statistics text (the same table as cat /dev/pqc/stats) once.
 *
 * The backend spec is the one used by diagd and the OTA agent: devpqc:/dev/pqc/ctl, sock:<path>,
 * direct:<keyspec>. Only pqcd/core calls liboqs; this tool does not include <oqs/...>.
 */
#include "pqc_backend.h"
#include "pqc_wire.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_LINE   (512 * 1024)
#define MAX_FILE   (64 * 1024)

static void usage(const char *a0) {
    fprintf(stderr,
            "usage: %s acvp-sigver -b <backend> [-l label] <dsa65_sigver_pure.tsv>\n"
            "       %s ietf -b <backend> <ietf-cases.tsv> <cases dir>\n"
            "       %s stats -b <backend>\n", a0, a0, a0);
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode hex into a new buffer (at least one byte allocated so an empty field is not NULL). */
static uint8_t *hex_decode(const char *h, size_t *out_len) {
    size_t n = strlen(h);
    if (n % 2 != 0) return NULL;
    uint8_t *b = (uint8_t *)malloc(n / 2 + 1);
    if (!b) return NULL;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hexval((unsigned char)h[2 * i]), lo = hexval((unsigned char)h[2 * i + 1]);
        if (hi < 0 || lo < 0) { free(b); return NULL; }
        b[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n / 2;
    return b;
}

static int split_tabs(char *line, char **cols, int max) {
    int n = 0;
    char *p = line;
    while (n < max) {
        cols[n++] = p;
        char *t = strchr(p, '\t');
        if (!t) break;
        *t = '\0';
        p = t + 1;
    }
    return n;
}

/* expect column: 1/0 or true/false (extract.py writes testPassed as 1 or 0). */
static int parse_expect(const char *s) {
    if (strcmp(s, "1") == 0 || strcmp(s, "true") == 0 || strcmp(s, "True") == 0) return 1;
    if (strcmp(s, "0") == 0 || strcmp(s, "false") == 0 || strcmp(s, "False") == 0) return 0;
    return -1;
}

static int cmd_acvp_sigver(const char *spec, const char *label, const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        printf("RESULT %s dsa.sigver.pure N/A cases file missing\n", label);
        return 1;
    }
    pqc_backend_t *b = pqc_backend_open(spec);
    if (!b) {
        fprintf(stderr, "cannot open backend %s\n", spec);
        fclose(fp);
        return 2;
    }
    char *line = (char *)malloc(MAX_LINE);
    if (!line) { fclose(fp); pqc_backend_close(b); return 2; }
    int total = 0, pass = 0;
    while (fgets(line, MAX_LINE, fp)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '#' || line[0] == '\0') continue;
        char *f[8];
        int nf = split_tabs(line, f, 8);
        total++;
        if (nf < 6) {
            printf("CASE dsa.sigver.pure %s FAIL malformed row: %d fields, want 6\n", f[0], nf);
            continue;
        }
        int expect = parse_expect(f[5]);
        size_t pk_len = 0, msg_len = 0, ctx_len = 0, sig_len = 0;
        uint8_t *pk = hex_decode(f[1], &pk_len), *msg = hex_decode(f[2], &msg_len);
        uint8_t *ctx = hex_decode(f[3], &ctx_len), *sig = hex_decode(f[4], &sig_len);
        const char *act = "input-error";
        int ok = 0;
        char rcbuf[32];
        if (pk && msg && ctx && sig && expect >= 0) {
            int rc = pqc_backend_verify_ctx(b, 65, msg, msg_len, ctx, ctx_len, sig, sig_len, pk, pk_len);
            if (rc == 0) act = "accept";
            else if (rc == 1) act = "reject";
            else { snprintf(rcbuf, sizeof(rcbuf), "error(%d)", rc); act = rcbuf; }
            ok = (rc == 0 && expect == 1) || (rc == 1 && expect == 0);
        }
        if (ok) pass++;
        printf("CASE dsa.sigver.pure %s %s expected=%s actual=%s ctx=%zuB", f[0], ok ? "PASS" : "FAIL",
               expect == 1 ? "accept" : expect == 0 ? "reject" : "invalid", act, ctx_len);
        if (nf >= 7 && f[6][0]) printf(" reason=%s", f[6]);
        printf("\n");
        free(pk); free(msg); free(ctx); free(sig);
    }
    free(line);
    fclose(fp);
    printf("RESULT %s dsa.sigver.pure %d/%d\n", label, pass, total);
    char st[4096];
    if (pqc_backend_stats(b, st, sizeof(st)) > 0) {
        /* the service view of the same requests, kept with the answers */
        for (char *p = strtok(st, "\n"); p; p = strtok(NULL, "\n")) printf("# stats %s\n", p);
    }
    pqc_backend_close(b);
    return (total > 0 && pass == total) ? 0 : 1;
}

static int read_file(const char *dir, const char *name, uint8_t **buf, size_t *len) {
    char path[2048];
    if (snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path)) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    uint8_t *b = (uint8_t *)malloc(MAX_FILE);
    if (!b) { fclose(f); return -1; }
    size_t n = fread(b, 1, MAX_FILE, f);
    int more = fgetc(f) != EOF;
    fclose(f);
    if (more) { free(b); return -1; }
    *buf = b;
    *len = n;
    return 0;
}

static uint32_t alg_of(const char *level) {
    if (strcmp(level, "ML-DSA-44") == 0) return 44;
    if (strcmp(level, "ML-DSA-65") == 0) return 65;
    if (strcmp(level, "ML-DSA-87") == 0) return 87;
    return 0;
}

static const char *judge(pqc_backend_t *b, uint32_t alg, const uint8_t *m, size_t ml,
                         const uint8_t *s, size_t sl, const uint8_t *pk, size_t pkl) {
    int rc = pqc_backend_verify(b, alg, m, ml, s, sl, pk, pkl);
    if (rc == 0) return "pass";
    if (rc == 1) return "fail";
    /* a public key of the wrong length is refused by the service (-EINVAL): not a valid signature */
    if (rc == -EINVAL) return "fail";
    return "error";
}

static int cmd_ietf(const char *spec, const char *tsv_path, const char *cases_dir) {
    FILE *tsv = fopen(tsv_path, "r");
    if (!tsv) { perror(tsv_path); return 66; }
    pqc_backend_t *b = pqc_backend_open(spec);
    if (!b) { fprintf(stderr, "cannot open backend %s\n", spec); fclose(tsv); return 2; }
    const char *kind = strncmp(spec, "devpqc:", 7) == 0 ? "devpqc" : strncmp(spec, "sock:", 5) == 0 ? "sockd" : "direct";
    char line[8192];
    int lineno = 0, rows = 0, read_errors = 0, parse_col = -1;
    printf("impl\tlevel\tbackend\tverdict\ttamper_sig\ttamper_tbs\tnote\n");
    while (fgets(line, sizeof(line), tsv)) {
        line[strcspn(line, "\r\n")] = '\0';
        char *cols[64];
        int nc = split_tabs(line, cols, 64);
        if (lineno++ == 0) {
            for (int i = 0; i < nc; i++) if (strcmp(cols[i], "parse") == 0) parse_col = i;
            continue;
        }
        if (nc < 2 || cols[0][0] == '\0') continue;
        rows++;
        const char *impl = cols[0], *level = cols[1];
        if (parse_col >= 0 && parse_col < nc && strcmp(cols[parse_col], "ok") != 0) {
            printf("%s\t%s\t%s\tfail\tfail\tfail\tsplit parse %s\n", impl, level, kind, cols[parse_col]);
            continue;
        }
        char dir[2048];
        snprintf(dir, sizeof(dir), "%s/%s/%s", cases_dir, impl, level);
        uint8_t *tbs = NULL, *sig = NULL, *pk = NULL, *tsig = NULL, *ttbs = NULL;
        size_t tl = 0, sl = 0, pl = 0, tsl = 0, ttl = 0;
        uint32_t alg = alg_of(level);
        if (!alg || read_file(dir, "tbs.bin", &tbs, &tl) || read_file(dir, "sig.bin", &sig, &sl) ||
            read_file(dir, "pk.raw", &pk, &pl) || read_file(dir, "tamper-sig.bin", &tsig, &tsl) ||
            read_file(dir, "tamper-tbs.bin", &ttbs, &ttl)) {
            printf("%s\t%s\t%s\terror\terror\terror\tread error\n", impl, level, kind);
            read_errors++;
        } else {
            printf("%s\t%s\t%s\t%s\t%s\t%s\t\n", impl, level, kind,
                   judge(b, alg, tbs, tl, sig, sl, pk, pl),
                   judge(b, alg, tbs, tl, tsig, tsl, pk, pl),
                   judge(b, alg, ttbs, ttl, sig, sl, pk, pl));
        }
        free(tbs); free(sig); free(pk); free(tsig); free(ttbs);
    }
    fclose(tsv);
    pqc_backend_close(b);
    fprintf(stderr, "rows %d read_errors %d\n", rows, read_errors);
    return (rows > 0 && read_errors == 0) ? 0 : 1;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc < 2) { usage(argv[0]); return 64; }
    const char *cmd = argv[1];
    const char *spec = NULL, *label = "backend";
    int opt;
    optind = 2;
    while ((opt = getopt(argc, argv, "b:l:")) != -1) {
        switch (opt) {
        case 'b': spec = optarg; break;
        case 'l': label = optarg; break;
        default: usage(argv[0]); return 64;
        }
    }
    if (!spec) { usage(argv[0]); return 64; }
    if (strcmp(cmd, "acvp-sigver") == 0 && argc - optind == 1) {
        return cmd_acvp_sigver(spec, label, argv[optind]);
    }
    if (strcmp(cmd, "ietf") == 0 && argc - optind == 2) {
        return cmd_ietf(spec, argv[optind], argv[optind + 1]);
    }
    if (strcmp(cmd, "stats") == 0 && argc - optind == 0) {
        pqc_backend_t *b = pqc_backend_open(spec);
        if (!b) { fprintf(stderr, "cannot open backend %s\n", spec); return 2; }
        static char st[32768];
        int n = pqc_backend_stats(b, st, sizeof(st));
        pqc_backend_close(b);
        if (n <= 0) { fprintf(stderr, "no statistics from %s (%d)\n", spec, n); return 1; }
        fputs(st, stdout);
        return 0;
    }
    usage(argv[0]);
    return 64;
}
