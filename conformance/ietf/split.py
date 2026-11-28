#!/usr/bin/env python3
"""Split IETF Hackathon ML-DSA certificates into signed bytes, signature, public key and OIDs.

Run with `python3 -I`. Imports only the standard library and pyca/cryptography (50.x).

Input: the sparse checkout made by conformance/ietf/fetch.sh (ext/pqc-certificates).
The per-implementation zips providers/<impl>/artifacts_certs_r5.zip are read in place.
Selected entries: <name>-2.16.840.1.101.3.4.3.{17,18,19}_ta.der, the pure ML-DSA-44/65/87
self-signed trust anchors in R5 naming. Hybrid (*_with_*), composite (1.3.6.1.5.5.7.6.*)
and HashML-DSA (2.16.840.1.101.3.4.3.32-34) entries are out of scope.

Each certificate is split twice, by a small DER walker in this file and by pyca, and the
two must agree on TBS bytes, signature and raw public key. A certificate whose signature or
key OID is not the ML-DSA OID in its file name (for example a draft OID) is a parse failure
and is counted as a failure.

Judges per certificate:
  pyca      MLDSA<n>PublicKey.verify(sig, tbs), empty context
  x509      openssl verify -no_check_time -check_ss_sig -CAfile cert cert   (OpenSSL 3.5.9)
  raw       openssl pkeyutl -verify -rawin over the split TBS, signature and key
Two 1-bit tampered copies per certificate, each judged by the same three:
  tamper-sig  one bit flipped in the middle byte of the signature
  tamper-tbs  one bit flipped in the middle byte of the public key inside the TBS
A correct judge passes the original and fails both tampered copies.

Outputs (under ext/, never committed):
  ext/ietf-cases.tsv                         one row per certificate
  ext/ietf-cases/<impl>/<level>/             cert.der tbs.bin sig.bin pk.raw spki.der
                                             tamper-sig.der tamper-tbs.der
                                             tamper-sig.bin tamper-tbs.bin
Committed summary: conformance/ietf/MANIFEST.json (counts taken from the TSV rows).

Usage:
  python3 -I conformance/ietf/split.py              split, judge, write TSV and MANIFEST
  python3 -I conformance/ietf/split.py --selftest   synthetic checks, then the real set;
                                                     exit 1 unless every tampered copy fails
  python3 -I conformance/ietf/split.py --recount    print k, m, failures recounted from the TSV
Env: OPENSSL (default /opt/homebrew/opt/openssl@3.5/bin/openssl), PQC_CERTS_DIR.
"""

import csv
import datetime
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

import cryptography
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
CERTS = os.environ.get("PQC_CERTS_DIR", os.path.join(ROOT, "ext", "pqc-certificates"))
TSV = os.path.join(ROOT, "ext", "ietf-cases.tsv")
CASES = os.path.join(ROOT, "ext", "ietf-cases")
MANIFEST = os.path.join(ROOT, "conformance", "ietf", "MANIFEST.json")
OPENSSL = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3.5/bin/openssl")
REPO_URL = "https://github.com/IETF-Hackathon/pqc-certificates"

LEVELS = {
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", 1312, 2420, mldsa.MLDSA44PublicKey),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", 1952, 3309, mldsa.MLDSA65PublicKey),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", 2592, 4627, mldsa.MLDSA87PublicKey),
}
ENTRY_RE = re.compile(r"(?:^|/)(?P<name>[^/]+)-(?P<oid>2\.16\.840\.1\.101\.3\.4\.3\.1[789])_ta\.der$")

COLUMNS = [
    "impl", "level", "entry", "file_oid", "sig_oid", "tbs_sig_oid", "spki_oid", "params_absent",
    "parse", "der_bytes", "tbs_bytes", "sig_bytes", "pk_bytes", "der_sha256", "not_after",
    "pyca", "ossl_x509", "ossl_raw",
    "tamper_sig_pyca", "tamper_sig_x509", "tamper_sig_raw",
    "tamper_tbs_pyca", "tamper_tbs_x509", "tamper_tbs_raw",
    "ossl_x509_error",
]
JUDGE_COLS = ["pyca", "ossl_x509", "ossl_raw"]
TAMPER_COLS = [c for c in COLUMNS if c.startswith("tamper_")]


# ---------------------------------------------------------------- DER walker

class DerError(ValueError):
    pass


def tlv(buf, off):
    """Return (tag, content_start, end) of the TLV at off. Definite lengths only."""
    if off + 2 > len(buf):
        raise DerError("truncated header")
    tag = buf[off]
    if tag & 0x1F == 0x1F:
        raise DerError("multi-byte tag")
    first = buf[off + 1]
    if first < 0x80:
        length, hdr = first, 2
    else:
        n = first & 0x7F
        if n == 0 or n > 4 or off + 2 + n > len(buf):
            raise DerError("bad length")
        length, hdr = int.from_bytes(buf[off + 2:off + 2 + n], "big"), 2 + n
    end = off + hdr + length
    if end > len(buf):
        raise DerError("length past end")
    return tag, off + hdr, end


def children(buf, start, end):
    out, off = [], start
    while off < end:
        tag, cs, ce = tlv(buf, off)
        out.append((tag, off, cs, ce))
        off = ce
    if off != end:
        raise DerError("children overrun")
    return out


def oid_str(content):
    if not content:
        raise DerError("empty OID")
    first = content[0]
    parts = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    val = 0
    for b in content[1:]:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def alg_id(buf, node):
    """AlgorithmIdentifier SEQUENCE -> (oid, params_absent)."""
    tag, _, cs, ce = node
    if tag != 0x30:
        raise DerError("AlgorithmIdentifier not a SEQUENCE")
    kids = children(buf, cs, ce)
    if not kids or kids[0][0] != 0x06:
        raise DerError("AlgorithmIdentifier without OID")
    return oid_str(buf[kids[0][2]:kids[0][3]]), len(kids) == 1


def der_split(der):
    """Certificate -> dict with tbs, sig, pk, spki, OIDs and byte offsets."""
    tag, cs, ce = tlv(der, 0)
    if tag != 0x30 or ce != len(der):
        raise DerError("Certificate not one SEQUENCE")
    top = children(der, cs, ce)
    if len(top) != 3:
        raise DerError("Certificate does not have 3 elements")
    tbs_node, alg_node, sig_node = top
    if tbs_node[0] != 0x30 or sig_node[0] != 0x03:
        raise DerError("bad Certificate element tags")
    sig_oid, sig_params_absent = alg_id(der, alg_node)
    bits = der[sig_node[2]:sig_node[3]]
    if not bits or bits[0] != 0:
        raise DerError("signature BIT STRING has unused bits")
    tbs_kids = children(der, tbs_node[2], tbs_node[3])
    i = 1 if tbs_kids and tbs_kids[0][0] == 0xA0 else 0
    if len(tbs_kids) < i + 6:
        raise DerError("TBS too short")
    tbs_sig_oid, tbs_params_absent = alg_id(der, tbs_kids[i + 1])
    spki_node = tbs_kids[i + 5]
    if spki_node[0] != 0x30:
        raise DerError("SPKI not a SEQUENCE")
    spki_kids = children(der, spki_node[2], spki_node[3])
    if len(spki_kids) != 2 or spki_kids[1][0] != 0x03:
        raise DerError("SPKI shape")
    spki_oid, spki_params_absent = alg_id(der, spki_kids[0])
    pk_bits = der[spki_kids[1][2]:spki_kids[1][3]]
    if not pk_bits or pk_bits[0] != 0:
        raise DerError("key BIT STRING has unused bits")
    return {
        "tbs": der[tbs_node[1]:tbs_node[3]],
        "tbs_off": tbs_node[1],
        "sig": bits[1:],
        "sig_off": sig_node[2] + 1,
        "pk": pk_bits[1:],
        "pk_off": spki_kids[1][2] + 1,
        "spki": der[spki_node[1]:spki_node[3]],
        "sig_oid": sig_oid,
        "tbs_sig_oid": tbs_sig_oid,
        "spki_oid": spki_oid,
        "params_absent": sig_params_absent and tbs_params_absent and spki_params_absent,
    }


def enc(tag, content):
    n = len(content)
    if n < 0x80:
        head = bytes([tag, n])
    else:
        nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
        head = bytes([tag, 0x80 | len(nb)]) + nb
    return head + content


def enc_oid(dotted):
    parts = [int(p) for p in dotted.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return enc(0x06, bytes(out))


def with_oid(der, new_oid):
    """Rebuild a certificate with every ML-DSA AlgorithmIdentifier OID replaced (selftest)."""
    alg = enc(0x30, enc_oid(new_oid))
    _, cs, ce = tlv(der, 0)
    tbs_node, _, sig_node = children(der, cs, ce)
    kids = children(der, tbs_node[2], tbs_node[3])
    i = 1 if kids[0][0] == 0xA0 else 0
    parts = [der[k[1]:k[3]] for k in kids]
    parts[i + 1] = alg
    spki = kids[i + 5]
    spki_kids = children(der, spki[2], spki[3])
    parts[i + 5] = enc(0x30, alg + der[spki_kids[1][1]:spki_kids[1][3]])
    tbs = enc(0x30, b"".join(parts))
    return enc(0x30, tbs + alg + der[sig_node[1]:sig_node[3]])


# ---------------------------------------------------------------- judges

def flip(buf, off):
    b = bytearray(buf)
    b[off] ^= 0x01
    return bytes(b)


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr)


def x509_error(out):
    m = re.search(r"error (\d+) at (\d+) depth", out)
    if m:
        return "err%s@%s" % (m.group(1), m.group(2))
    line = next((l.strip() for l in out.splitlines() if l.strip()), "")
    return re.sub(r"\s+", " ", re.sub(r"^.*?:", "", line))[:80] or "fail"


def ossl_x509(cert_path):
    rc, out = run([OPENSSL, "verify", "-no_check_time", "-check_ss_sig", "-CAfile", cert_path, cert_path])
    ok = rc == 0 and out.strip().endswith(": OK")
    return ("pass" if ok else "fail"), ("" if ok else x509_error(out))


def ossl_raw(spki_path, tbs_path, sig_path):
    rc, out = run([OPENSSL, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", spki_path,
                   "-rawin", "-in", tbs_path, "-sigfile", sig_path])
    return "pass" if rc == 0 and "Signature Verified Successfully" in out else "fail"


def pyca_verify(keycls, pk, sig, tbs):
    try:
        keycls.from_public_bytes(pk).verify(sig, tbs)
        return "pass"
    except Exception:
        return "fail"


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)


def judge(impl, entry, file_oid, der, outdir):
    """Split one certificate, write its parts, judge original and tampered copies."""
    level, pk_len, sig_len, keycls = LEVELS[file_oid]
    row = {c: "na" for c in COLUMNS}
    row.update(impl=impl, level=level, entry=entry, file_oid=file_oid, der_bytes=str(len(der)),
               der_sha256=hashlib.sha256(der).hexdigest(), ossl_x509_error="")
    for c in ("sig_oid", "tbs_sig_oid", "spki_oid", "params_absent", "tbs_bytes", "sig_bytes",
              "pk_bytes", "not_after"):
        row[c] = ""
    os.makedirs(outdir, exist_ok=True)
    write(os.path.join(outdir, "cert.der"), der)
    problems = []
    try:
        d = der_split(der)
    except DerError as e:
        row["parse"] = "fail:der:" + str(e).replace(" ", "-")
        return row
    row.update(sig_oid=d["sig_oid"], tbs_sig_oid=d["tbs_sig_oid"], spki_oid=d["spki_oid"],
               params_absent="yes" if d["params_absent"] else "no", tbs_bytes=str(len(d["tbs"])),
               sig_bytes=str(len(d["sig"])), pk_bytes=str(len(d["pk"])))
    for name in ("sig_oid", "tbs_sig_oid", "spki_oid"):
        if d[name] != file_oid:
            problems.append("oid:" + name)
    if len(d["pk"]) != pk_len:
        problems.append("pk-len")
    if len(d["sig"]) != sig_len:
        problems.append("sig-len")
    try:
        cert = x509.load_der_x509_certificate(der)
        row["not_after"] = cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        if cert.tbs_certificate_bytes != d["tbs"] or cert.signature != d["sig"]:
            problems.append("pyca-der-mismatch")
        if cert.signature_algorithm_oid.dotted_string != d["sig_oid"]:
            problems.append("pyca-sig-oid")
        pub = cert.public_key()
        if not isinstance(pub, keycls) or pub.public_bytes_raw() != d["pk"]:
            problems.append("pyca-key")
    except Exception as e:  # pyca refuses the certificate or its key (e.g. a draft OID)
        problems.append("pyca:" + type(e).__name__)
    row["parse"] = "ok" if not problems else "fail:" + ",".join(problems)

    tbs, sig, pk = d["tbs"], d["sig"], d["pk"]
    sig_flip = d["sig_off"] + len(sig) // 2
    pk_in_tbs = d["pk_off"] + len(pk) // 2
    t_sig_der = flip(der, sig_flip)
    t_tbs_der = flip(der, pk_in_tbs)
    t_tbs = flip(tbs, pk_in_tbs - d["tbs_off"])
    t_sig = flip(sig, len(sig) // 2)
    assert sum(bin(a ^ b).count("1") for a, b in zip(der, t_sig_der)) == 1
    assert sum(bin(a ^ b).count("1") for a, b in zip(der, t_tbs_der)) == 1
    assert der_split(t_tbs_der)["tbs"] == t_tbs and der_split(t_sig_der)["sig"] == t_sig
    files = {"tbs.bin": tbs, "sig.bin": sig, "pk.raw": pk, "spki.der": d["spki"],
             "tamper-sig.der": t_sig_der, "tamper-tbs.der": t_tbs_der,
             "tamper-sig.bin": t_sig, "tamper-tbs.bin": t_tbs}
    for name, data in files.items():
        write(os.path.join(outdir, name), data)
    p = lambda n: os.path.join(outdir, n)
    good_key = len(pk) == pk_len
    row["pyca"] = pyca_verify(keycls, pk, sig, tbs) if good_key else "fail"
    row["ossl_x509"], row["ossl_x509_error"] = ossl_x509(p("cert.der"))
    row["ossl_raw"] = ossl_raw(p("spki.der"), p("tbs.bin"), p("sig.bin"))
    row["tamper_sig_pyca"] = pyca_verify(keycls, pk, t_sig, tbs) if good_key else "fail"
    row["tamper_sig_x509"] = ossl_x509(p("tamper-sig.der"))[0]
    row["tamper_sig_raw"] = ossl_raw(p("spki.der"), p("tbs.bin"), p("tamper-sig.bin"))
    row["tamper_tbs_pyca"] = pyca_verify(keycls, pk, sig, t_tbs) if good_key else "fail"
    row["tamper_tbs_x509"] = ossl_x509(p("tamper-tbs.der"))[0]
    row["tamper_tbs_raw"] = ossl_raw(p("spki.der"), p("tamper-tbs.bin"), p("sig.bin"))
    return row


# ---------------------------------------------------------------- real set

def selected_entries():
    prov = os.path.join(CERTS, "providers")
    if not os.path.isdir(prov):
        sys.exit("missing %s (run conformance/ietf/fetch.sh first)" % prov)
    for impl in sorted(os.listdir(prov)):
        z = os.path.join(prov, impl, "artifacts_certs_r5.zip")
        if not os.path.isfile(z):
            continue
        with zipfile.ZipFile(z) as zf:
            for entry in sorted(zf.namelist()):
                m = ENTRY_RE.search(entry)
                if m:
                    yield impl, entry, m.group("oid"), zf.read(entry)


def split_all():
    if os.path.isdir(CASES):
        shutil.rmtree(CASES)
    rows = []
    for impl, entry, oid, der in selected_entries():
        rows.append(judge(impl, entry, oid, der, os.path.join(CASES, impl, LEVELS[oid][0])))
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=COLUMNS, delimiter="\t", lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    os.makedirs(os.path.dirname(TSV), exist_ok=True)
    with open(TSV, "w", encoding="utf-8") as f:
        f.write(buf.getvalue())
    return rows


def read_tsv():
    with open(TSV, encoding="utf-8") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def counts(rows):
    impls = sorted({r["impl"] for r in rows})
    ok = [r for r in rows if r["parse"] == "ok"]
    c = {
        "k_implementations": len(impls),
        "m_certificates": len(rows),
        "parse_failures": len(rows) - len(ok),
        "by_level": {lv: sum(r["level"] == lv for r in rows) for lv, _, _, _ in LEVELS.values()},
        "pyca_verify_pass": sum(r["pyca"] == "pass" for r in rows),
        "openssl_x509_verify_pass": sum(r["ossl_x509"] == "pass" for r in rows),
        "openssl_raw_verify_pass": sum(r["ossl_raw"] == "pass" for r in rows),
        "all_judges_pass": sum(r["parse"] == "ok" and all(r[j] == "pass" for j in JUDGE_COLS) for r in rows),
        "failures": sum(not (r["parse"] == "ok" and all(r[j] == "pass" for j in JUDGE_COLS)) for r in rows),
        "params_absent_no": sum(r["params_absent"] == "no" for r in rows),
        "tamper_judgements": len(rows) * len(TAMPER_COLS),
        "tamper_rejected": sum(r[c] == "fail" for r in rows for c in TAMPER_COLS),
    }
    return impls, c


def tool_versions():
    rc, out = run([OPENSSL, "version"])
    return {
        "openssl": out.strip() if rc == 0 else "missing: " + OPENSSL,
        "pyca_cryptography": cryptography.__version__,
        "python": platform.python_version(),
    }


def write_manifest(rows):
    impls, c = counts(rows)
    fp = ""
    lst = CERTS + ".zips.sha256"
    if os.path.isfile(lst):
        with open(lst, "rb") as f:
            fp = hashlib.sha256(f.read()).hexdigest()
    rc, head = run(["git", "-C", CERTS, "rev-parse", "HEAD"])
    with open(TSV, "rb") as f:
        tsv_sha = hashlib.sha256(f.read()).hexdigest()
    per_impl = {}
    for r in rows:
        ok = r["parse"] == "ok" and all(r[j] == "pass" for j in JUDGE_COLS)
        why = [] if ok else ([r["parse"]] if r["parse"] != "ok" else []) + \
            ["%s:%s" % (j, r[j]) for j in JUDGE_COLS if r[j] != "pass"] + \
            ([r["ossl_x509_error"]] if r["ossl_x509_error"] else [])
        per_impl.setdefault(r["impl"], {})[r["level"]] = "pass" if ok else "fail " + " ".join(why)
    manifest = {
        "what": "IETF Hackathon pqc-certificates R5: pure ML-DSA-44/65/87 self-signed trust anchors, "
                "split into TBS, signature, public key and OIDs, judged by pyca and OpenSSL 3.5.9. "
                "Counts are recomputed from ext/ietf-cases.tsv. Certificates are not in this repository.",
        "generated": datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=9))).strftime("%Y-%m-%d %H:%M KST"),
        "source": {
            "repo": REPO_URL,
            "commit": head.strip() if rc == 0 else "unknown",
            "zips": "providers/*/artifacts_certs_r5.zip",
            "zip_list_sha256": fp,
            "fetch": "bash conformance/ietf/fetch.sh",
        },
        "selection": "zip entries matching <name>-2.16.840.1.101.3.4.3.{17,18,19}_ta.der; "
                     "hybrid, composite and HashML-DSA entries excluded",
        "tools": tool_versions(),
        "judges": {
            "pyca": "MLDSA<n>PublicKey.from_public_bytes(pk).verify(sig, tbs), empty context",
            "openssl_x509": "openssl verify -no_check_time -check_ss_sig -CAfile cert cert",
            "openssl_raw": "openssl pkeyutl -verify -pubin -keyform DER -inkey spki.der -rawin -in tbs.bin -sigfile sig.bin",
            "tamper": "1 bit flipped in the middle byte of the signature (tamper-sig) or of the public key inside the TBS (tamper-tbs)",
            "failure": "parse failure (wrong or draft OID, length, pyca refusal, DER error) or any judge not pass",
        },
        "tsv": "ext/ietf-cases.tsv",
        "tsv_sha256": tsv_sha,
        "tsv_columns": COLUMNS,
        "counts": c,
        "implementations": impls,
        "per_implementation": per_impl,
    }
    with open(MANIFEST, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=1)
        f.write("\n")
    return manifest


# ---------------------------------------------------------------- selftest

def synthetic_cert(level_oid, sign_oid=None):
    import datetime as dt
    from cryptography.x509.oid import NameOID
    cls = {"2.16.840.1.101.3.4.3.17": mldsa.MLDSA44PrivateKey,
           "2.16.840.1.101.3.4.3.18": mldsa.MLDSA65PrivateKey,
           "2.16.840.1.101.3.4.3.19": mldsa.MLDSA87PrivateKey}[level_oid]
    key = cls.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "split.py selftest")])
    start = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(start).not_valid_after(start + dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .sign(key, None))
    return cert.public_bytes(serialization.Encoding.DER)


def selftest():
    failures = []
    tmp = tempfile.mkdtemp(prefix="selftest-", dir=os.path.join(ROOT, "ext"))
    try:
        # 1. synthetic certificates: originals pass, tampered fail, a draft OID is a parse failure
        for oid, (level, _, _, _) in LEVELS.items():
            der = synthetic_cert(oid)
            r = judge("selftest", "synthetic", oid, der, os.path.join(tmp, level))
            if r["parse"] != "ok" or any(r[j] != "pass" for j in JUDGE_COLS):
                failures.append("synthetic %s original: parse=%s %s" % (level, r["parse"], [r[j] for j in JUDGE_COLS]))
            if any(r[c] != "fail" for c in TAMPER_COLS):
                failures.append("synthetic %s tamper not rejected: %s" % (level, [r[c] for c in TAMPER_COLS]))
            draft = with_oid(der, "1.3.6.1.4.1.2.267.12.6.5")  # Dilithium round-3 draft OID
            rd = judge("selftest", "draft-oid", oid, draft, os.path.join(tmp, level + "-draft"))
            if not rd["parse"].startswith("fail"):
                failures.append("synthetic %s draft OID not counted as parse failure" % level)
            print("synthetic %s: parse=%s judges=%s tamper=%s draft-oid parse=%s" % (
                level, r["parse"], "/".join(r[j] for j in JUDGE_COLS),
                "/".join(r[c] for c in TAMPER_COLS), rd["parse"]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # 2. the real set: every tampered copy must fail every judge
    rows = split_all()
    impls, c = counts(rows)
    bad = [(r["impl"], r["level"], col, r[col]) for r in rows for col in TAMPER_COLS if r[col] != "fail"]
    for b in bad:
        failures.append("real tamper not rejected: %s %s %s=%s" % b)
    print("real set: k=%d m=%d parse_failures=%d all_judges_pass=%d" % (
        c["k_implementations"], c["m_certificates"], c["parse_failures"], c["all_judges_pass"]))
    print("OpenSSL tamper judgements: %d, rejected %d" % (
        sum(1 for r in rows for col in TAMPER_COLS if "pyca" not in col),
        sum(r[col] == "fail" for r in rows for col in TAMPER_COLS if "pyca" not in col)))
    print("all tamper judgements (pyca + OpenSSL): %d, rejected %d" % (c["tamper_judgements"], c["tamper_rejected"]))
    if not rows:
        failures.append("no ML-DSA certificates selected")
    for f in failures:
        print("FAIL", f)
    print("selftest", "FAIL" if failures else "PASS")
    return 1 if failures else 0


def main(argv):
    if not os.access(OPENSSL, os.X_OK):
        sys.exit("OpenSSL not found at %s (set OPENSSL)" % OPENSSL)
    if argv[1:] == ["--selftest"]:
        return selftest()
    if argv[1:] == ["--recount"]:
        impls, c = counts(read_tsv())
        print(json.dumps({k: c[k] for k in ("k_implementations", "m_certificates", "parse_failures", "failures")}))
        return 0
    if argv[1:]:
        print(__doc__)
        return 64
    rows = split_all()
    m = write_manifest(rows)
    print(json.dumps(m["counts"], indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
