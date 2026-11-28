#!/usr/bin/env python3
"""
UDS host tester for service 0x29 certificate authentication.
Implements PROTOCOL.md over TCP (length-prefixed framing).
Supports subcommands: selftest, mkcerts, auth, negative, load.
"""

import argparse
import datetime
import hashlib
import json
import os
import socket
import struct
import sys
import tempfile
import time

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import mldsa, ed25519
    from cryptography.x509.oid import NameOID
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

try:
    import udsoncan
    from udsoncan.services import Authentication as UdsoncanAuth
    HAVE_UDSONCAN = True
except ImportError:
    HAVE_UDSONCAN = False

MAX_PDU_LEN = 32768
DEFAULT_PORT = 18029
DEFAULT_HOST = "127.0.0.1"
DEFAULT_HARD_TIMEOUT_MS = 15000

ML_DSA_44_OID_BYTES = bytes([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11])
ML_DSA_65_OID_BYTES = bytes([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12])
ML_DSA_87_OID_BYTES = bytes([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13])

ML_DSA_SIZES = {
    "ML-DSA-44": {"pk": 1312, "sig": 2420, "class": "MLDSA44"},
    "ML-DSA-65": {"pk": 1952, "sig": 3309, "class": "MLDSA65"},
    "ML-DSA-87": {"pk": 2592, "sig": 4627, "class": "MLDSA87"},
    44: {"pk": 1312, "sig": 2420, "class": "MLDSA44"},
    65: {"pk": 1952, "sig": 3309, "class": "MLDSA65"},
    87: {"pk": 2592, "sig": 4627, "class": "MLDSA87"},
}

def apply_priority(prio):
    """Apply thread priority on Linux if requested."""
    if prio is None:
        return
    try:
        if hasattr(os, "sched_setscheduler") and hasattr(os, "SCHED_FIFO") and hasattr(os, "sched_param"):
            os.sched_setscheduler(0, os.SCHED_FIFO, os.sched_param(prio))
        else:
            sys.stderr.write("priority not applied: SCHED_FIFO not supported on this platform\n")
    except Exception as exc:
        sys.stderr.write(f"priority not applied: {exc}\n")

# ---------- Framing ----------

def encode_frame(pdu: bytes) -> bytes:
    if len(pdu) < 1 or len(pdu) > MAX_PDU_LEN:
        raise ValueError(f"PDU length {len(pdu)} outside allowed range 1..{MAX_PDU_LEN}")
    return struct.pack(">I", len(pdu)) + pdu

def read_exact(sock: socket.socket, n: int, deadline: float) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        now = time.monotonic()
        remaining = deadline - now
        if remaining <= 0:
            raise socket.timeout("timed out reading from socket")
        sock.settimeout(remaining)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by peer")
        buf.extend(chunk)
    return bytes(buf)

def recv_frame(sock: socket.socket, deadline: float) -> bytes:
    hdr = read_exact(sock, 4, deadline)
    (length,) = struct.unpack(">I", hdr)
    if length < 1 or length > MAX_PDU_LEN:
        raise ValueError(f"received frame length {length} outside 1..{MAX_PDU_LEN}")
    return read_exact(sock, length, deadline)

# ---------- Raw Encoders ----------

def raw_req_auth_config() -> bytes:
    return bytes([0x29, 0x08])

def raw_req_deauth() -> bytes:
    return bytes([0x29, 0x00])

def raw_req_verify_unidirectional(cert: bytes, challenge: bytes) -> bytes:
    return struct.pack(">BBBH", 0x29, 0x01, 0x00, len(cert)) + cert + struct.pack(">H", len(challenge)) + challenge

def raw_req_verify_bidirectional(cert: bytes, challenge: bytes) -> bytes:
    return struct.pack(">BBBH", 0x29, 0x02, 0x00, len(cert)) + cert + struct.pack(">H", len(challenge)) + challenge

def raw_req_proof_of_ownership(proof: bytes) -> bytes:
    return struct.pack(">BBH", 0x29, 0x03, len(proof)) + proof + b"\x00\x00"

def raw_req_read_did_f1a0() -> bytes:
    return bytes([0x22, 0xF1, 0xA0])

def raw_req_write_did_f1a0(val: int) -> bytes:
    return bytes([0x2E, 0xF1, 0xA0, val & 0xFF])

def raw_req_tester_present() -> bytes:
    return bytes([0x3E, 0x00])

# ---------- udsoncan Encoders ----------

def udsoncan_req_auth_config() -> bytes:
    return UdsoncanAuth.make_request(
        authentication_task=UdsoncanAuth.AuthenticationTask.authenticationConfiguration
    ).get_payload()

def udsoncan_req_deauth() -> bytes:
    return UdsoncanAuth.make_request(
        authentication_task=UdsoncanAuth.AuthenticationTask.deAuthenticate
    ).get_payload()

def udsoncan_req_verify_unidirectional(cert: bytes, challenge: bytes) -> bytes:
    return UdsoncanAuth.make_request(
        authentication_task=UdsoncanAuth.AuthenticationTask.verifyCertificateUnidirectional,
        communication_configuration=0,
        certificate_client=cert,
        challenge_client=challenge
    ).get_payload()

def udsoncan_req_verify_bidirectional(cert: bytes, challenge: bytes) -> bytes:
    return UdsoncanAuth.make_request(
        authentication_task=UdsoncanAuth.AuthenticationTask.verifyCertificateBidirectional,
        communication_configuration=0,
        certificate_client=cert,
        challenge_client=challenge
    ).get_payload()

def udsoncan_req_proof_of_ownership(proof: bytes) -> bytes:
    return UdsoncanAuth.make_request(
        authentication_task=UdsoncanAuth.AuthenticationTask.proofOfOwnership,
        proof_of_ownership_client=proof,
        ephemeral_public_key_client=b""
    ).get_payload()

def make_req(encoder: str, kind: str, **kwargs) -> bytes:
    use_udsoncan = (encoder == "udsoncan") or (encoder == "auto" and HAVE_UDSONCAN)
    if kind == "auth_config":
        return udsoncan_req_auth_config() if use_udsoncan else raw_req_auth_config()
    elif kind == "deauth":
        return udsoncan_req_deauth() if use_udsoncan else raw_req_deauth()
    elif kind == "verify_unidirectional":
        cert = kwargs["cert"]
        ch = kwargs["challenge"]
        return udsoncan_req_verify_unidirectional(cert, ch) if use_udsoncan else raw_req_verify_unidirectional(cert, ch)
    elif kind == "verify_bidirectional":
        cert = kwargs["cert"]
        ch = kwargs["challenge"]
        return udsoncan_req_verify_bidirectional(cert, ch) if use_udsoncan else raw_req_verify_bidirectional(cert, ch)
    elif kind == "proof_of_ownership":
        proof = kwargs["proof"]
        return udsoncan_req_proof_of_ownership(proof) if use_udsoncan else raw_req_proof_of_ownership(proof)
    elif kind == "read_did":
        return raw_req_read_did_f1a0()
    elif kind == "write_did":
        return raw_req_write_did_f1a0(kwargs["val"])
    elif kind == "tester_present":
        return raw_req_tester_present()
    else:
        raise ValueError(f"Unknown request kind {kind}")

# ---------- Response Parser ----------

class ParsedResponse:
    def __init__(self):
        self.is_positive = False
        self.is_pending = False
        self.sid = None
        self.subfn = None
        self.nrc = None
        self.return_value = None
        self.challenge_server = None
        self.certificate_server = None
        self.proof_of_ownership_server = None
        self.did_val = None
        self.raw = b""

def parse_response(pdu: bytes, expected_sid: int) -> ParsedResponse:
    res = ParsedResponse()
    res.raw = pdu
    if len(pdu) < 2:
        raise ValueError(f"Response PDU too short: {len(pdu)} bytes")

    first_byte = pdu[0]
    if first_byte == 0x7F:
        if len(pdu) != 3:
            raise ValueError(f"Negative response length must be 3 bytes, got {len(pdu)}")
        sid = pdu[1]
        nrc = pdu[2]
        if sid != expected_sid:
            raise ValueError(f"Negative response SID mismatch: expected 0x{expected_sid:02X}, got 0x{sid:02X}")
        res.sid = sid
        res.nrc = nrc
        if nrc == 0x78:
            res.is_pending = True
        else:
            res.is_positive = False
        return res

    expected_pos_sid = expected_sid + 0x40
    if first_byte != expected_pos_sid:
        raise ValueError(f"Positive response SID mismatch: expected 0x{expected_pos_sid:02X}, got 0x{first_byte:02X}")

    res.is_positive = True
    res.sid = expected_sid

    if expected_sid == 0x3E:  # TesterPresent
        if len(pdu) != 2:
            raise ValueError(f"TesterPresent response length must be 2, got {len(pdu)}")
        res.subfn = pdu[1]
        return res

    if expected_sid == 0x22:  # ReadDataByIdentifier
        if len(pdu) != 4:
            raise ValueError(f"Read DID response length must be 4, got {len(pdu)}")
        did = struct.unpack(">H", pdu[1:3])[0]
        if did != 0xF1A0:
            raise ValueError(f"DID mismatch: expected 0xF1A0, got 0x{did:04X}")
        res.did_val = pdu[3]
        return res

    if expected_sid == 0x2E:  # WriteDataByIdentifier
        if len(pdu) != 3:
            raise ValueError(f"Write DID response length must be 3, got {len(pdu)}")
        did = struct.unpack(">H", pdu[1:3])[0]
        if did != 0xF1A0:
            raise ValueError(f"DID mismatch: expected 0xF1A0, got 0x{did:04X}")
        return res

    if expected_sid == 0x29:  # Authentication
        subfn = pdu[1]
        res.subfn = subfn
        if subfn == 0x08:
            if len(pdu) != 3:
                raise ValueError(f"0x29 0x08 response length must be 3, got {len(pdu)}")
            res.return_value = pdu[2]
            return res
        elif subfn == 0x00:
            if len(pdu) != 3:
                raise ValueError(f"0x29 0x00 response length must be 3, got {len(pdu)}")
            res.return_value = pdu[2]
            return res
        elif subfn == 0x01:
            # 69 01 ret(1) lenChall(2) chall(lenChall) lenEph(2)
            if len(pdu) < 7:
                raise ValueError(f"0x29 0x01 response too short: {len(pdu)}")
            res.return_value = pdu[2]
            len_chall = struct.unpack(">H", pdu[3:5])[0]
            off = 5
            if len(pdu) < off + len_chall + 2:
                raise ValueError("0x29 0x01 response truncated at challenge")
            res.challenge_server = pdu[off:off + len_chall]
            off += len_chall
            len_eph = struct.unpack(">H", pdu[off:off + 2])[0]
            off += 2
            if len(pdu) != off + len_eph:
                raise ValueError("0x29 0x01 response length mismatch")
            return res
        elif subfn == 0x02:
            # 69 02 ret(1) lenChall(2) chall lenCert(2) cert lenProof(2) proof lenEph(2) eph
            if len(pdu) < 11:
                raise ValueError(f"0x29 0x02 response too short: {len(pdu)}")
            res.return_value = pdu[2]
            len_chall = struct.unpack(">H", pdu[3:5])[0]
            off = 5
            if len(pdu) < off + len_chall + 2:
                raise ValueError("0x29 0x02 response truncated at challenge")
            res.challenge_server = pdu[off:off + len_chall]
            off += len_chall

            len_cert = struct.unpack(">H", pdu[off:off + 2])[0]
            off += 2
            if len(pdu) < off + len_cert + 2:
                raise ValueError("0x29 0x02 response truncated at cert")
            res.certificate_server = pdu[off:off + len_cert]
            off += len_cert

            len_proof = struct.unpack(">H", pdu[off:off + 2])[0]
            off += 2
            if len(pdu) < off + len_proof + 2:
                raise ValueError("0x29 0x02 response truncated at proof")
            res.proof_of_ownership_server = pdu[off:off + len_proof]
            off += len_proof

            len_eph = struct.unpack(">H", pdu[off:off + 2])[0]
            off += 2
            if len(pdu) != off + len_eph:
                raise ValueError("0x29 0x02 response length mismatch")
            return res
        elif subfn == 0x03:
            # 69 03 ret(1) lenSess(2) sess(lenSess)
            if len(pdu) < 5:
                raise ValueError(f"0x29 0x03 response too short: {len(pdu)}")
            res.return_value = pdu[2]
            len_sess = struct.unpack(">H", pdu[3:5])[0]
            if len(pdu) != 5 + len_sess:
                raise ValueError("0x29 0x03 response length mismatch")
            return res
        else:
            raise ValueError(f"Unsupported 0x29 subfunction 0x{subfn:02X}")

    return res

# ---------- Network Request Execution with Timing ----------

class RequestRecord:
    def __init__(self, seq: int, label: str, step: str):
        self.seq = seq
        self.label = label
        self.step = step
        self.t_send_ns = 0
        self.t_first_ns = None
        self.t_final_ns = None
        self.first_ms = None
        self.final_ms = None
        self.pending_count = 0
        self.max_pending_gap_ms = None
        self.outcome = "conn_error"
        self.nrc = None
        self.final_response = None

    def to_csv_line(self) -> str:
        t_first_s = str(self.t_first_ns) if self.t_first_ns is not None else ""
        t_final_s = str(self.t_final_ns) if self.t_final_ns is not None else ""
        first_ms_s = f"{self.first_ms:.3f}" if self.first_ms is not None else ""
        final_ms_s = f"{self.final_ms:.3f}" if self.final_ms is not None else ""
        gap_ms_s = f"{self.max_pending_gap_ms:.3f}" if self.max_pending_gap_ms is not None else ""
        nrc_s = f"0x{self.nrc:02X}" if self.nrc is not None else ""
        return (
            f"{self.seq},{self.label},{self.step},{self.t_send_ns},{t_first_s},{t_final_s},"
            f"{first_ms_s},{final_ms_s},{self.pending_count},{gap_ms_s},{self.outcome},{nrc_s}"
        )

def execute_request(
    sock: socket.socket,
    pdu: bytes,
    expected_sid: int,
    seq: int,
    label: str,
    step: str,
    hard_timeout_ms: int
) -> RequestRecord:
    rec = RequestRecord(seq, label, step)
    frame = encode_frame(pdu)
    timeout_s = hard_timeout_ms / 1000.0
    deadline = time.monotonic() + timeout_s

    gap_start_ns = None
    gaps_ms = []

    rec.t_send_ns = time.monotonic_ns()
    try:
        sock.sendall(frame)
    except Exception:
        rec.outcome = "conn_error"
        return rec

    while True:
        try:
            resp_pdu = recv_frame(sock, deadline)
            t_recv_ns = time.monotonic_ns()
        except socket.timeout:
            rec.outcome = "no_response"
            if gap_start_ns is not None:
                gaps_ms.append((time.monotonic_ns() - gap_start_ns) / 1e6)
            break
        except Exception:
            rec.outcome = "conn_error"
            if gap_start_ns is not None:
                gaps_ms.append((time.monotonic_ns() - gap_start_ns) / 1e6)
            break

        if rec.t_first_ns is None:
            rec.t_first_ns = t_recv_ns
            rec.first_ms = (t_recv_ns - rec.t_send_ns) / 1e6

        try:
            parsed = parse_response(resp_pdu, expected_sid)
        except Exception:
            rec.outcome = "conn_error"
            break

        if parsed.is_pending:
            rec.pending_count += 1
            if gap_start_ns is not None:
                gaps_ms.append((t_recv_ns - gap_start_ns) / 1e6)
            gap_start_ns = t_recv_ns
            continue
        else:
            rec.t_final_ns = t_recv_ns
            rec.final_ms = (t_recv_ns - rec.t_send_ns) / 1e6
            rec.final_response = parsed
            if gap_start_ns is not None:
                gaps_ms.append((t_recv_ns - gap_start_ns) / 1e6)
            if parsed.is_positive:
                rec.outcome = "positive"
            else:
                rec.outcome = "negative"
                rec.nrc = parsed.nrc
            break

    if rec.pending_count > 0 and gaps_ms:
        rec.max_pending_gap_ms = max(gaps_ms)

    return rec

def open_connection(host: str, port: int) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.connect((host, port))
    return s

# ---------- Certificate Generation (mkcerts) ----------

def generate_key_for_alg(alg_name: str):
    if alg_name == "ML-DSA-44":
        return mldsa.MLDSA44PrivateKey.generate()
    elif alg_name == "ML-DSA-65":
        return mldsa.MLDSA65PrivateKey.generate()
    elif alg_name == "ML-DSA-87":
        return mldsa.MLDSA87PrivateKey.generate()
    else:
        raise ValueError(f"Unsupported algorithm {alg_name}")

def public_key_from_raw(alg_name: str, raw_pk: bytes):
    if alg_name == "ML-DSA-44":
        return mldsa.MLDSA44PublicKey.from_public_bytes(raw_pk)
    elif alg_name == "ML-DSA-65":
        return mldsa.MLDSA65PublicKey.from_public_bytes(raw_pk)
    elif alg_name == "ML-DSA-87":
        return mldsa.MLDSA87PublicKey.from_public_bytes(raw_pk)
    else:
        raise ValueError(f"Unsupported algorithm {alg_name}")

def make_cert(
    subject_cn: str,
    issuer_cn: str,
    public_key,
    signing_key,
    not_before: datetime.datetime,
    not_after: datetime.datetime
) -> bytes:
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    cert = builder.sign(signing_key, None)
    return cert.public_bytes(serialization.Encoding.DER)

def write_private_key_pem(path: str, key):
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    with open(path, "wb") as f:
        f.write(pem)
    os.chmod(path, 0o600)

def cmd_mkcerts(out_dir: str, ecu_pk_path: str, alg: str = "ML-DSA-65", days: int = 365):
    if not HAVE_CRYPTO:
        sys.stderr.write("cryptography module is required for mkcerts\n")
        sys.exit(1)

    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    abs_out = os.path.abspath(out_dir)
    if abs_out == repo_root or abs_out.startswith(repo_root + os.sep):
        rel = os.path.relpath(abs_out, repo_root)
        parts = rel.split(os.sep)
        first_dir = parts[0]
        if not (first_dir == "ext" or first_dir.startswith("build")):
            sys.stderr.write(f"Refusing to write certs into repo directory {rel} (only ext/ or build*/ allowed)\n")
            sys.exit(64)

    if alg not in ML_DSA_SIZES:
        sys.stderr.write(f"Unsupported algorithm {alg}\n")
        sys.exit(64)

    expected_pk_len = ML_DSA_SIZES[alg]["pk"]
    expected_sig_len = ML_DSA_SIZES[alg]["sig"]
    with open(ecu_pk_path, "rb") as f:
        ecu_pk_raw = f.read()

    if len(ecu_pk_raw) != expected_pk_len:
        sys.stderr.write(f"ECU pk size mismatch: expected {expected_pk_len}, got {len(ecu_pk_raw)}\n")
        sys.exit(64)

    os.makedirs(abs_out, exist_ok=True)
    neg_dir = os.path.join(abs_out, "neg")
    os.makedirs(neg_dir, exist_ok=True)

    ca_key = generate_key_for_alg(alg)
    tester_key = generate_key_for_alg(alg)
    ecu_pub = public_key_from_raw(alg, ecu_pk_raw)

    now = datetime.datetime.now(datetime.timezone.utc)
    valid_nb = now - datetime.timedelta(hours=1)
    valid_na = now + datetime.timedelta(days=days)

    ca_der = make_cert("PQC demo CA", "PQC demo CA", ca_key.public_key(), ca_key, valid_nb, valid_na)
    tester_der = make_cert("PQC demo tester", "PQC demo CA", tester_key.public_key(), ca_key, valid_nb, valid_na)
    ecu_der = make_cert("PQC demo ECU", "PQC demo CA", ecu_pub, ca_key, valid_nb, valid_na)

    # Negative certs
    # 1. tampered_sig: tamper middle byte of signatureValue
    tampered_sig_der = bytearray(tester_der)
    mid_sig_offset = len(tampered_sig_der) - (expected_sig_len // 2)
    tampered_sig_der[mid_sig_offset] ^= 0x01
    tampered_sig_der = bytes(tampered_sig_der)

    # 2. wrong_issuer: issued by second CA (Other CA)
    other_ca_key = generate_key_for_alg(alg)
    wrong_issuer_der = make_cert("PQC demo tester", "Other CA", tester_key.public_key(), other_ca_key, valid_nb, valid_na)

    # 3. expired: notBefore and notAfter in past
    exp_nb = now - datetime.timedelta(days=20)
    exp_na = now - datetime.timedelta(days=10)
    expired_der = make_cert("PQC demo tester", "PQC demo CA", tester_key.public_key(), ca_key, exp_nb, exp_na)

    # 4. garbage: 64 non-DER bytes
    garbage_der = b"\xFF" * 64

    # 5. wrong_type: Ed25519 public key, signed by ML-DSA CA
    ed_key = ed25519.Ed25519PrivateKey.generate()
    wrong_type_der = make_cert("PQC demo tester", "PQC demo CA", ed_key.public_key(), ca_key, valid_nb, valid_na)

    files_to_write = {
        "ca.der": (ca_der, "Root CA certificate (ML-DSA)"),
        "tester.der": (tester_der, "Tester client certificate (ML-DSA)"),
        "ecu.der": (ecu_der, "ECU server certificate (ML-DSA)"),
        "neg/tampered_sig.der": (tampered_sig_der, "Tester cert with corrupted signature bit -> 0x51"),
        "neg/wrong_issuer.der": (wrong_issuer_der, "Tester cert issued by untrusted Other CA -> 0x52"),
        "neg/expired.der": (expired_der, "Tester cert with expired validity window -> 0x50"),
        "neg/garbage.der": (garbage_der, "64 non-DER bytes -> 0x54"),
        "neg/wrong_type.der": (wrong_type_der, "Cert with Ed25519 public key -> 0x53"),
    }

    manifest = {"files": []}
    for rel_path, (content, purpose) in files_to_write.items():
        full_path = os.path.join(abs_out, rel_path)
        with open(full_path, "wb") as f:
            f.write(content)
        sha256 = hashlib.sha256(content).hexdigest()
        manifest["files"].append({
            "name": rel_path,
            "sha256": sha256,
            "size": len(content),
            "purpose": purpose
        })

    # Private keys (0600)
    write_private_key_pem(os.path.join(abs_out, "ca.key.pem"), ca_key)
    write_private_key_pem(os.path.join(abs_out, "tester.key.pem"), tester_key)

    with open(os.path.join(abs_out, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)

# ---------- subcommands: auth, negative, load ----------

def load_keys_and_certs(certs_dir: str):
    ca_der_path = os.path.join(certs_dir, "ca.der")
    tester_der_path = os.path.join(certs_dir, "tester.der")
    tester_key_path = os.path.join(certs_dir, "tester.key.pem")

    with open(ca_der_path, "rb") as f:
        ca_der = f.read()
    with open(tester_der_path, "rb") as f:
        tester_der = f.read()
    with open(tester_key_path, "rb") as f:
        tester_key_pem = f.read()

    ca_cert = x509.load_der_x509_certificate(ca_der)
    tester_key = serialization.load_pem_private_key(tester_key_pem, password=None)

    return ca_cert, tester_der, tester_key

def check_ecu_response(ca_cert, resp_02, challenge_client: bytes):
    """ECU side check done by the tester, outside any timed request (qx05-host.md 3.1).
    Raises on failure: returnValue 0x11 (PROTOCOL.md 2.3), certServer issued by our CA
    and signed by it, proofOfOwnershipServer over the tester challenge."""
    if resp_02.return_value != 0x11:
        raise ValueError(f"29-02 returnValue 0x{resp_02.return_value:02X}, expected 0x11")
    ecu_cert = x509.load_der_x509_certificate(resp_02.certificate_server)
    if ecu_cert.issuer != ca_cert.subject:
        raise ValueError("ECU certificate issuer does not match CA subject")
    try:
        ca_cert.public_key().verify(ecu_cert.signature, ecu_cert.tbs_certificate_bytes)
    except Exception:
        raise ValueError("ECU certificate signature does not verify under the CA")
    try:
        ecu_cert.public_key().verify(resp_02.proof_of_ownership_server,
                                     b"UDS29-APCE-POWN-SERVER" + challenge_client)
    except Exception:
        raise ValueError("ECU proof of ownership does not verify")

def outcome_29_03(rec) -> str:
    """'positive' only for 69 03 with returnValue 0x12 (PROTOCOL.md 2.3)."""
    if rec.outcome == "positive":
        rv = rec.final_response.return_value
        return "positive" if rv == 0x12 else f"returnValue 0x{rv:02X}"
    return f"0x{rec.nrc:02X}" if rec.nrc is not None else rec.outcome

def cmd_auth(args):
    apply_priority(args.prio)
    ca_cert, tester_der, tester_key = load_keys_and_certs(args.certs)
    sock = open_connection(args.host, args.port)
    label = args.label or "tester"
    hard_timeout = args.hard_timeout_ms
    encoder = args.encoder

    seq = 0
    success = False
    last_ms = None
    reject_nrc = None

    try:
        # Step 1: 29 08 AuthenticationConfiguration
        pdu_08 = make_req(encoder, "auth_config")
        rec_08 = execute_request(sock, pdu_08, 0x29, seq, label, "29-08", hard_timeout)
        seq += 1
        print(f"step 29-08 {rec_08.outcome} final_ms={rec_08.final_ms}")
        if rec_08.outcome != "positive":
            reject_nrc = rec_08.nrc
            raise RuntimeError(f"29-08 failed with outcome {rec_08.outcome}")

        # Step 2: 29 02 verifyCertificateBidirectional
        challenge_client = os.urandom(32)
        pdu_02 = make_req(encoder, "verify_bidirectional", cert=tester_der, challenge=challenge_client)
        rec_02 = execute_request(sock, pdu_02, 0x29, seq, label, "29-02", hard_timeout)
        seq += 1
        print(f"step 29-02 {rec_02.outcome} final_ms={rec_02.final_ms}")
        if rec_02.outcome != "positive":
            reject_nrc = rec_02.nrc
            raise RuntimeError(f"29-02 failed with outcome {rec_02.outcome}")

        # ECU Verification on tester side
        resp_02 = rec_02.final_response
        check_ecu_response(ca_cert, resp_02, challenge_client)

        # Step 3: 29 03 proofOfOwnership
        tester_pown_msg = b"UDS29-APCE-POWN-CLIENT" + resp_02.challenge_server
        proof_client = tester_key.sign(tester_pown_msg)
        pdu_03 = make_req(encoder, "proof_of_ownership", proof=proof_client)
        rec_03 = execute_request(sock, pdu_03, 0x29, seq, label, "29-03", hard_timeout)
        seq += 1
        print(f"step 29-03 {rec_03.outcome} final_ms={rec_03.final_ms}")
        got_03 = outcome_29_03(rec_03)
        if got_03 != "positive":
            reject_nrc = rec_03.nrc
            raise RuntimeError(f"29-03 failed with {got_03}")

        # Step 4: 2E F1 A0 Write DID
        write_val = 0x5A
        pdu_2e = make_req(encoder, "write_did", val=write_val)
        rec_2e = execute_request(sock, pdu_2e, 0x2E, seq, label, "2E", hard_timeout)
        seq += 1
        print(f"step 2E {rec_2e.outcome} final_ms={rec_2e.final_ms}")
        if rec_2e.outcome != "positive":
            reject_nrc = rec_2e.nrc
            raise RuntimeError(f"2E failed with outcome {rec_2e.outcome}")

        # Step 5: 22 F1 A0 Read DID
        pdu_22 = make_req(encoder, "read_did")
        rec_22 = execute_request(sock, pdu_22, 0x22, seq, label, "22", hard_timeout)
        seq += 1
        print(f"step 22 {rec_22.outcome} final_ms={rec_22.final_ms}")
        if rec_22.outcome != "positive" or rec_22.final_response.did_val != write_val:
            reject_nrc = rec_22.nrc
            raise RuntimeError(f"22 failed with outcome {rec_22.outcome}")

        success = True
        last_ms = rec_22.final_ms
        print("AUTH ACCEPTED")

    except Exception as exc:
        print(f"AUTH REJECTED nrc={'0x' + hex(reject_nrc)[2:].upper() if reject_nrc is not None else 'error: ' + str(exc)}")
    finally:
        sock.close()

    if args.events:
        t_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        event = {
            "kind": "auth",
            "t_utc": t_utc,
            "label": label,
            "case": "valid",
            "expected": "positive",
            "got": "positive" if success else (f"0x{reject_nrc:02X}" if reject_nrc is not None else "conn_error"),
            "ok": success,
            "ms": last_ms
        }
        with open(args.events, "a") as f:
            f.write(json.dumps(event) + "\n")

    sys.exit(0 if success else 1)

def cmd_negative(args):
    apply_priority(args.prio)
    ca_cert, tester_der, tester_key = load_keys_and_certs(args.certs)
    label = args.label or "tester"
    hard_timeout = args.hard_timeout_ms
    encoder = args.encoder
    neg_dir = os.path.join(args.certs, "neg")

    # Determine signature length from key type
    sig_len = 3309
    if hasattr(tester_key, "public_key"):
        pk_len = len(tester_key.public_key().public_bytes_raw())
        for sz in ML_DSA_SIZES.values():
            if isinstance(sz, dict) and sz.get("pk") == pk_len:
                sig_len = sz["sig"]
                break

    cases = [
        ("valid", "positive"),
        ("write_unauth", "0x34"),
        ("pown_without_cert", "0x24"),
        ("tampered_sig", "0x51"),
        ("wrong_issuer", "0x52"),
        ("expired", "0x50"),
        ("garbage", "0x54"),
        ("wrong_type", "0x53"),
        ("bad_proof", "0x58"),
        ("short_proof", "0x58"),
    ]

    all_ok = True
    results_table = []
    events = []

    for case_name, expected in cases:
        if case_name == "expired" and args.skip_expired:
            continue

        sock = None
        got = None
        last_ms = None
        try:
            sock = open_connection(args.host, args.port)
            seq = 0

            if case_name == "valid":
                ch = os.urandom(32)
                pdu_02 = make_req(encoder, "verify_bidirectional", cert=tester_der, challenge=ch)
                r02 = execute_request(sock, pdu_02, 0x29, seq, label, "29-02", hard_timeout)
                seq += 1
                if r02.outcome == "positive":
                    try:
                        check_ecu_response(ca_cert, r02.final_response, ch)
                    except Exception as exc:
                        raise RuntimeError(f"ECU check failed: {exc}")
                    server_ch = r02.final_response.challenge_server
                    proof = tester_key.sign(b"UDS29-APCE-POWN-CLIENT" + server_ch)
                    pdu_03 = make_req(encoder, "proof_of_ownership", proof=proof)
                    r03 = execute_request(sock, pdu_03, 0x29, seq, label, "29-03", hard_timeout)
                    last_ms = r03.final_ms
                    got = outcome_29_03(r03)
                else:
                    got = f"0x{r02.nrc:02X}" if r02.nrc is not None else r02.outcome
                    last_ms = r02.final_ms

            elif case_name == "write_unauth":
                pdu_2e = make_req(encoder, "write_did", val=1)
                r = execute_request(sock, pdu_2e, 0x2E, seq, label, "2E", hard_timeout)
                last_ms = r.final_ms
                got = f"0x{r.nrc:02X}" if r.nrc is not None else r.outcome

            elif case_name == "pown_without_cert":
                zero_proof = b"\x00" * sig_len
                pdu_03 = make_req(encoder, "proof_of_ownership", proof=zero_proof)
                r = execute_request(sock, pdu_03, 0x29, seq, label, "29-03", hard_timeout)
                last_ms = r.final_ms
                got = f"0x{r.nrc:02X}" if r.nrc is not None else r.outcome

            elif case_name in ("tampered_sig", "wrong_issuer", "expired", "garbage", "wrong_type"):
                cert_file = os.path.join(neg_dir, f"{case_name}.der")
                with open(cert_file, "rb") as f:
                    bad_cert = f.read()
                ch = os.urandom(32)
                pdu_02 = make_req(encoder, "verify_bidirectional", cert=bad_cert, challenge=ch)
                r = execute_request(sock, pdu_02, 0x29, seq, label, "29-02", hard_timeout)
                last_ms = r.final_ms
                got = f"0x{r.nrc:02X}" if r.nrc is not None else r.outcome

            elif case_name == "bad_proof":
                ch = os.urandom(32)
                pdu_02 = make_req(encoder, "verify_bidirectional", cert=tester_der, challenge=ch)
                r02 = execute_request(sock, pdu_02, 0x29, seq, label, "29-02", hard_timeout)
                seq += 1
                if r02.outcome == "positive":
                    server_ch = bytearray(r02.final_response.challenge_server)
                    server_ch[0] ^= 0x01
                    bad_proof = tester_key.sign(b"UDS29-APCE-POWN-CLIENT" + bytes(server_ch))
                    pdu_03 = make_req(encoder, "proof_of_ownership", proof=bad_proof)
                    r03 = execute_request(sock, pdu_03, 0x29, seq, label, "29-03", hard_timeout)
                    last_ms = r03.final_ms
                    got = f"0x{r03.nrc:02X}" if r03.nrc is not None else r03.outcome
                else:
                    got = f"0x{r02.nrc:02X}" if r02.nrc is not None else r02.outcome
                    last_ms = r02.final_ms

            elif case_name == "short_proof":
                ch = os.urandom(32)
                pdu_02 = make_req(encoder, "verify_bidirectional", cert=tester_der, challenge=ch)
                r02 = execute_request(sock, pdu_02, 0x29, seq, label, "29-02", hard_timeout)
                seq += 1
                if r02.outcome == "positive":
                    pdu_03 = make_req(encoder, "proof_of_ownership", proof=b"\x00" * 10)
                    r03 = execute_request(sock, pdu_03, 0x29, seq, label, "29-03", hard_timeout)
                    last_ms = r03.final_ms
                    got = f"0x{r03.nrc:02X}" if r03.nrc is not None else r03.outcome
                else:
                    got = f"0x{r02.nrc:02X}" if r02.nrc is not None else r02.outcome
                    last_ms = r02.final_ms

        except Exception as exc:
            got = f"error: {exc}"
        finally:
            if sock:
                sock.close()

        ok = (got == expected)
        if not ok:
            all_ok = False
        results_table.append((case_name, expected, got, "PASS" if ok else "FAIL", last_ms))

        t_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        events.append({
            "kind": "auth",
            "t_utc": t_utc,
            "label": label,
            "case": case_name,
            "expected": expected,
            "got": got,
            "ok": ok,
            "ms": last_ms
        })

    # Print results table
    print(f"{'Case':<20} {'Expected':<12} {'Got':<12} {'Result':<8} {'ms':<10}")
    print("-" * 65)
    for name, exp, g, res, ms_val in results_table:
        ms_str = f"{ms_val:.3f}" if ms_val is not None else "null"
        print(f"{name:<20} {exp:<12} {g:<12} {res:<8} {ms_str:<10}")

    if args.events:
        with open(args.events, "a") as f:
            for ev in events:
                f.write(json.dumps(ev) + "\n")

    sys.exit(0 if all_ok else 1)

def cmd_load(args):
    label = args.label
    hard_timeout = args.hard_timeout_ms
    encoder = args.encoder
    count = args.count
    interval_ms = args.interval_ms
    with_write = args.with_write

    if count is None or interval_ms is None or count < 1 or interval_ms < 0:
        sys.stderr.write("--count (>= 1) and --interval-ms (>= 0) are required\n")
        sys.exit(64)
    if not label or "," in label:
        sys.stderr.write("--label is required for load and must not contain a comma\n")
        sys.exit(64)
    apply_priority(args.prio)
    ca_cert, tester_der, tester_key = load_keys_and_certs(args.certs)
    ecu_checked = False

    # Pre-generate client challenges to avoid crypto/random overhead during measurement
    challenges = [os.urandom(32) for _ in range(count)]

    try:
        sock = open_connection(args.host, args.port)
    except OSError as exc:
        # the loop below records conn_error rows and retries on the next start time
        sys.stderr.write(f"initial connection failed: {exc}\n")
        sock = None
    records = []
    late_starts = 0
    seq = 0

    t0_mono = time.monotonic()

    for i in range(count):
        target_start_time = t0_mono + (i * interval_ms / 1000.0)
        now = time.monotonic()
        if now < target_start_time:
            time.sleep(target_start_time - now)
        elif now > target_start_time + 0.001:
            late_starts += 1

        # Check connection
        if sock is None:
            try:
                sock = open_connection(args.host, args.port)
            except Exception:
                # Log conn_error records
                r = RequestRecord(seq, label, "29-02")
                r.t_send_ns = time.monotonic_ns()
                r.outcome = "conn_error"
                records.append(r)
                seq += 1
                continue

        # Send 29 02
        pdu_02 = make_req(encoder, "verify_bidirectional", cert=tester_der, challenge=challenges[i])
        r_02 = execute_request(sock, pdu_02, 0x29, seq, label, "29-02", hard_timeout)
        records.append(r_02)
        seq += 1

        if r_02.outcome in ("no_response", "conn_error"):
            try:
                sock.close()
            except Exception:
                pass
            sock = None
            continue

        if r_02.outcome != "positive":
            continue

        resp_02 = r_02.final_response
        if not ecu_checked:
            # ECU side check once, outside any timed request
            try:
                check_ecu_response(ca_cert, resp_02, challenges[i])
            except Exception as exc:
                sys.stderr.write(f"ECU check failed on the first authentication: {exc}\n")
                sys.exit(1)
            ecu_checked = True

        # Send 29 03
        tester_pown_msg = b"UDS29-APCE-POWN-CLIENT" + resp_02.challenge_server
        proof_client = tester_key.sign(tester_pown_msg)
        pdu_03 = make_req(encoder, "proof_of_ownership", proof=proof_client)
        r_03 = execute_request(sock, pdu_03, 0x29, seq, label, "29-03", hard_timeout)
        # QX06 ISSUES 3: a 69 03 counts as positive only with returnValue 0x12 (PROTOCOL.md 2.3),
        # the same rule as the negative suite (outcome_29_03). Anything else is 'unexpected'.
        if r_03.outcome == "positive" and outcome_29_03(r_03) != "positive":
            r_03.outcome = "unexpected"
        records.append(r_03)
        seq += 1

        if r_03.outcome in ("no_response", "conn_error"):
            try:
                sock.close()
            except Exception:
                pass
            sock = None
            continue

        if with_write and r_03.outcome == "positive":
            pdu_2e = make_req(encoder, "write_did", val=(i & 0xFF))
            r_2e = execute_request(sock, pdu_2e, 0x2E, seq, label, "2E", hard_timeout)
            records.append(r_2e)
            seq += 1
            if r_2e.outcome in ("no_response", "conn_error"):
                try:
                    sock.close()
                except Exception:
                    pass
                sock = None

    if sock:
        try:
            sock.close()
        except Exception:
            pass

    # Write CSV
    header = "seq,label,step,t_send_ns,t_first_ns,t_final_ns,first_ms,final_ms,pending_count,max_pending_gap_ms,outcome,nrc"
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w") as f:
        f.write(header + "\n")
        for rec in records:
            f.write(rec.to_csv_line() + "\n")

    # Counts
    outcomes = {}
    for r in records:
        outcomes[r.outcome] = outcomes.get(r.outcome, 0) + 1

    pos_c = outcomes.get("positive", 0)
    neg_c = outcomes.get("negative", 0)
    no_resp_c = outcomes.get("no_response", 0)
    conn_err_c = outcomes.get("conn_error", 0)
    unexp_c = outcomes.get("unexpected", 0)
    auths = sum(1 for r in records if r.step == "29-02")
    sys.stderr.write(
        f"authentications={auths} requests={len(records)} positive={pos_c} negative={neg_c} "
        f"unexpected={unexp_c} no_response={no_resp_c} conn_error={conn_err_c} late_starts={late_starts}\n"
    )

# ---------- selftest ----------

def _expect_fail(fn, what: str):
    """Run fn and require it to raise. An AssertionError from fn itself counts as a failure."""
    try:
        fn()
    except AssertionError:
        raise
    except Exception:
        return
    raise AssertionError(f"{what}: expected an error, none raised")

def _udsoncan_view(pdu: bytes):
    """Interpret a 0x29 response with udsoncan, for comparison with parse_response."""
    r = udsoncan.Response.from_payload(pdu)
    UdsoncanAuth.interpret_response(r)
    sd = r.service_data
    def opt(name):
        v = getattr(sd, name, None)
        return bytes(v) if v is not None else None
    return {
        "return_value": sd.return_value,
        "challenge_server": opt("challenge_server"),
        "certificate_server": opt("certificate_server"),
        "proof_of_ownership_server": opt("proof_of_ownership_server"),
    }

def _own_view(pdu: bytes):
    p = parse_response(pdu, 0x29)
    return {
        "return_value": p.return_value,
        "challenge_server": p.challenge_server,
        "certificate_server": p.certificate_server,
        "proof_of_ownership_server": p.proof_of_ownership_server,
    }

def cmd_selftest():
    # 1. Framing encode/decode roundtrip, length 0 and 32769 rejected
    pdu = b"\x29\x08"
    frame = encode_frame(pdu)
    assert len(frame) == 6
    assert frame == b"\x00\x00\x00\x02\x29\x08"

    _expect_fail(lambda: encode_frame(b""), "length 0 frame")
    _expect_fail(lambda: encode_frame(b"A" * 32769), "length 32769 frame")
    assert encode_frame(b"A" * 32768)[:4] == b"\x00\x00\x80\x00"

    # recv_frame over a socket pair: round trip, then out of range lengths are rejected
    a, b = socket.socketpair()
    try:
        a.sendall(encode_frame(b"\x69\x08\x02"))
        assert recv_frame(b, time.monotonic() + 2.0) == b"\x69\x08\x02"
        a.sendall(struct.pack(">I", 0))
        _expect_fail(lambda: recv_frame(b, time.monotonic() + 2.0), "received length 0")
        a.sendall(struct.pack(">I", 32769))
        _expect_fail(lambda: recv_frame(b, time.monotonic() + 2.0), "received length 32769")
    finally:
        a.close()
        b.close()

    # 2. Raw encoder comparison against expected bytes
    raw_08 = raw_req_auth_config()
    assert raw_08 == bytes([0x29, 0x08])

    raw_00 = raw_req_deauth()
    assert raw_00 == bytes([0x29, 0x00])

    dummy_cert = b"\x30\x02\x01\x00"
    dummy_ch = b"\x11\x22\x33\x44"
    raw_01 = raw_req_verify_unidirectional(dummy_cert, dummy_ch)
    assert raw_01 == b"\x29\x01\x00\x00\x04\x30\x02\x01\x00\x00\x04\x11\x22\x33\x44"

    raw_02 = raw_req_verify_bidirectional(dummy_cert, dummy_ch)
    assert raw_02 == b"\x29\x02\x00\x00\x04\x30\x02\x01\x00\x00\x04\x11\x22\x33\x44"

    dummy_proof = b"\xAA" * 10
    raw_03 = raw_req_proof_of_ownership(dummy_proof)
    assert raw_03 == b"\x29\x03\x00\x0A" + dummy_proof + b"\x00\x00"

    raw_2e = raw_req_write_did_f1a0(0x77)
    assert raw_2e == b"\x2E\xF1\xA0\x77"

    raw_22 = raw_req_read_did_f1a0()
    assert raw_22 == b"\x22\xF1\xA0"

    raw_3e = raw_req_tester_present()
    assert raw_3e == b"\x3E\x00"

    if HAVE_UDSONCAN:
        assert udsoncan_req_auth_config() == raw_08
        assert udsoncan_req_deauth() == raw_00
        assert udsoncan_req_verify_unidirectional(dummy_cert, dummy_ch) == raw_01
        assert udsoncan_req_verify_bidirectional(dummy_cert, dummy_ch) == raw_02
        assert udsoncan_req_proof_of_ownership(dummy_proof) == raw_03
    else:
        print("udsoncan not installed: raw encoder only")

    # 3. Synthetic response PDUs parsing
    # 69 08 02
    p08 = parse_response(b"\x69\x08\x02", 0x29)
    assert p08.is_positive and p08.subfn == 0x08 and p08.return_value == 0x02

    # 69 01 11 00 20 <32 ch> 00 00
    ch32 = b"\x42" * 32
    syn_01 = b"\x69\x01\x11\x00\x20" + ch32 + b"\x00\x00"
    p01 = parse_response(syn_01, 0x29)
    assert p01.is_positive and p01.subfn == 0x01 and p01.challenge_server == ch32

    # 69 02 11 00 20 <32 ch> 00 04 <4 cert> 00 08 <8 sig> 00 00
    syn_02 = b"\x69\x02\x11\x00\x20" + ch32 + b"\x00\x04\xDE\xAD\xBE\xEF\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08\x00\x00"
    p02 = parse_response(syn_02, 0x29)
    assert p02.is_positive and p02.subfn == 0x02 and p02.certificate_server == b"\xDE\xAD\xBE\xEF"

    # 69 03 12 00 00
    p03 = parse_response(b"\x69\x03\x12\x00\x00", 0x29)
    assert p03.is_positive and p03.subfn == 0x03 and p03.return_value == 0x12

    # 7F 29 78
    p78 = parse_response(b"\x7F\x29\x78", 0x29)
    assert not p08.is_pending and p78.is_pending and p78.nrc == 0x78

    # 7F 29 51
    p51 = parse_response(b"\x7F\x29\x51", 0x29)
    assert not p51.is_positive and not p51.is_pending and p51.nrc == 0x51

    # Truncated and malformed responses must fail
    for bad in (
        b"\x69\x02\x11\x00\x20",              # cut inside the challenge
        syn_02[:-1],                          # cut inside the last length field
        syn_02 + b"\x00",                     # one trailing byte
        b"\x69\x03\x12\x00\x01",              # session key length 1, no byte
        b"\x7F\x29",                          # negative response without NRC
        b"\x7F\x22\x51",                      # negative response for another SID
        b"\x62\xF1\xA0\x01",                  # positive response for another SID
        b"\x69\x09\x00",                      # unsupported subfunction
    ):
        _expect_fail(lambda bad=bad: parse_response(bad, 0x29), f"malformed PDU {bad.hex()}")

    if HAVE_UDSONCAN:
        for good in (b"\x69\x08\x02", syn_01, syn_02, b"\x69\x03\x12\x00\x00"):
            assert _udsoncan_view(good) == _own_view(good), f"udsoncan parse differs for {good[:2].hex()}"
        print("udsoncan encoder and response parser match the raw encoder and own parser")

    # 4. In-memory ML-DSA-65 keys and proof of ownership
    k1 = mldsa.MLDSA65PrivateKey.generate()
    k2 = mldsa.MLDSA65PrivateKey.generate()
    server_chal = os.urandom(32)
    tester_proof = k1.sign(b"UDS29-APCE-POWN-CLIENT" + server_chal)
    assert len(tester_proof) == 3309
    k1.public_key().verify(tester_proof, b"UDS29-APCE-POWN-CLIENT" + server_chal)
    _expect_fail(
        lambda: k1.public_key().verify(tester_proof, b"UDS29-APCE-POWN-SERVER" + server_chal),
        "proof with the wrong prefix",
    )
    _expect_fail(
        lambda: k2.public_key().verify(tester_proof, b"UDS29-APCE-POWN-CLIENT" + server_chal),
        "proof checked with another key",
    )

    # 5. In-memory mkcerts test in TemporaryDirectory
    with tempfile.TemporaryDirectory() as tmpdir:
        dummy_ecu_pk_raw = k2.public_key().public_bytes_raw()
        dummy_pk_file = os.path.join(tmpdir, "dummy_ecu.pk")
        with open(dummy_pk_file, "wb") as f:
            f.write(dummy_ecu_pk_raw)

        certs_out = os.path.join(tmpdir, "certs")
        cmd_mkcerts(certs_out, dummy_pk_file, alg="ML-DSA-65", days=30)

        # Check files exist
        required_files = [
            "ca.der", "ca.key.pem", "tester.der", "tester.key.pem", "ecu.der",
            "neg/tampered_sig.der", "neg/wrong_issuer.der", "neg/expired.der",
            "neg/garbage.der", "neg/wrong_type.der", "manifest.json"
        ]
        for rf in required_files:
            p = os.path.join(certs_out, rf)
            assert os.path.exists(p), f"Missing file: {rf}"

        # Check negative defects
        ca_cert = x509.load_der_x509_certificate(open(os.path.join(certs_out, "ca.der"), "rb").read())

        def rd(name):
            with open(os.path.join(certs_out, name), "rb") as fh:
                return fh.read()

        ca_cert = x509.load_der_x509_certificate(rd("ca.der"))
        ca_pub = ca_cert.public_key()
        tester_raw = rd("tester.der")
        tester_cert = x509.load_der_x509_certificate(tester_raw)

        # valid certificates verify under the CA, ECU key is the one given
        for name in ("ca.der", "tester.der", "ecu.der"):
            c = x509.load_der_x509_certificate(rd(name))
            assert c.issuer == ca_cert.subject, f"{name} issuer"
            ca_pub.verify(c.signature, c.tbs_certificate_bytes)
        ecu_cert = x509.load_der_x509_certificate(rd("ecu.der"))
        assert ecu_cert.public_key().public_bytes_raw() == dummy_ecu_pk_raw

        # check_ecu_response: accepts a correct 69 02, rejects wrong returnValue, wrong proof, foreign cert
        tch = os.urandom(32)
        r02 = ParsedResponse()
        r02.return_value = 0x11
        r02.certificate_server = rd("ecu.der")
        r02.proof_of_ownership_server = k2.sign(b"UDS29-APCE-POWN-SERVER" + tch)
        check_ecu_response(ca_cert, r02, tch)
        r02.return_value = 0x12
        _expect_fail(lambda: check_ecu_response(ca_cert, r02, tch), "69 02 returnValue 0x12")
        r02.return_value = 0x11
        _expect_fail(lambda: check_ecu_response(ca_cert, r02, os.urandom(32)), "ECU proof over another challenge")
        r02.certificate_server = rd("neg/wrong_issuer.der")
        _expect_fail(lambda: check_ecu_response(ca_cert, r02, tch), "ECU cert from another CA")

        # tampered_sig: exactly one byte differs from tester.der, inside the signature, and it does not verify
        tamp_raw = rd("neg/tampered_sig.der")
        diff = [i for i in range(len(tester_raw)) if tester_raw[i] != tamp_raw[i]]
        assert len(tamp_raw) == len(tester_raw) and len(diff) == 1, "tampered_sig must differ in one byte"
        assert diff[0] >= len(tester_raw) - 3309, "tampered byte must be in the signature value"
        tamp = x509.load_der_x509_certificate(tamp_raw)
        assert tamp.tbs_certificate_bytes == tester_cert.tbs_certificate_bytes
        _expect_fail(lambda: ca_pub.verify(tamp.signature, tamp.tbs_certificate_bytes), "tampered_sig verify")

        # wrong_issuer: issuer != CA subject, and the CA key does not verify it
        wi = x509.load_der_x509_certificate(rd("neg/wrong_issuer.der"))
        assert wi.issuer != ca_cert.subject
        _expect_fail(lambda: ca_pub.verify(wi.signature, wi.tbs_certificate_bytes), "wrong_issuer verify")

        # expired: validity entirely in the past, otherwise valid under the CA
        exp = x509.load_der_x509_certificate(rd("neg/expired.der"))
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        assert exp.not_valid_after_utc < now_dt and exp.not_valid_before_utc < now_dt
        ca_pub.verify(exp.signature, exp.tbs_certificate_bytes)

        # garbage: 64 bytes, not DER
        gb = rd("neg/garbage.der")
        assert len(gb) == 64
        _expect_fail(lambda: x509.load_der_x509_certificate(gb), "garbage parse")

        # wrong_type: Ed25519 public key, signed by the ML-DSA CA
        wt = x509.load_der_x509_certificate(rd("neg/wrong_type.der"))
        assert isinstance(wt.public_key(), ed25519.Ed25519PublicKey)
        ca_pub.verify(wt.signature, wt.tbs_certificate_bytes)

        # private keys are 0600
        for name in ("ca.key.pem", "tester.key.pem"):
            assert (os.stat(os.path.join(certs_out, name)).st_mode & 0o777) == 0o600, f"{name} mode"

        # manifest lists every certificate with its hash
        with open(os.path.join(certs_out, "manifest.json")) as fh:
            man = json.load(fh)
        for entry in man["files"]:
            assert hashlib.sha256(rd(entry["name"])).hexdigest() == entry["sha256"], entry["name"]

        # --out inside the repo but outside ext/ and build*/ is refused with exit 64
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        try:
            cmd_mkcerts(os.path.join(repo_root, "tester", "certs-should-not-exist"), dummy_pk_file)
            raise AssertionError("mkcerts into tester/ must be refused")
        except SystemExit as e:
            assert e.code == 64
        assert not os.path.exists(os.path.join(repo_root, "tester", "certs-should-not-exist"))

    print("selftest PASS")
    sys.exit(0)

# ---------- CLI Entry Point ----------

def main():
    parser = argparse.ArgumentParser(description="UDS Service 0x29 Host Tester")
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    # selftest
    subparsers.add_parser("selftest", help="Run offline unit tests and self-checks")

    # mkcerts
    mk_p = subparsers.add_parser("mkcerts", help="Generate CA, tester, ECU and negative test certificates")
    mk_p.add_argument("--out", required=True, help="Output directory (must be ext/ or build*/ if in repo)")
    mk_p.add_argument("--ecu-pk", required=True, help="Raw ECU public key file from pqc-keygen")
    mk_p.add_argument("--alg", default="ML-DSA-65", choices=["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"], help="Algorithm")
    mk_p.add_argument("--days", type=int, default=365, help="Validity period in days")

    # Common network args
    def add_net_args(p):
        p.add_argument("--host", default=DEFAULT_HOST, help=f"Target host (default {DEFAULT_HOST})")
        p.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Target port (default {DEFAULT_PORT})")
        p.add_argument("--encoder", default="auto", choices=["auto", "udsoncan", "raw"], help="Encoder to use")
        p.add_argument(
            "--hard-timeout-ms",
            type=int,
            default=DEFAULT_HARD_TIMEOUT_MS,
            help="Upper bound wait time in ms to avoid connection hangs (not a timing verdict)"
        )
        p.add_argument("--prio", type=int, default=None, help="SCHED_FIFO thread priority (Linux only)")
        p.add_argument("--certs", required=True, help="Directory containing mkcerts certificates")
        p.add_argument("--label", default=None,
                       help="Configuration name written to CSV and events (required for load, default 'tester' otherwise)")
        p.add_argument("--events", default=None, help="Path to append JSONL events")

    # auth
    auth_p = subparsers.add_parser("auth", help="Perform full authentication exchange")
    add_net_args(auth_p)

    # negative
    neg_p = subparsers.add_parser("negative", help="Run negative test suite against target")
    add_net_args(neg_p)
    neg_p.add_argument("--skip-expired", action="store_true", help="Skip expired certificate case (e.g. for diagd -n)")

    # load
    load_p = subparsers.add_parser("load", help="Run benchmark load test measuring latency")
    add_net_args(load_p)
    load_p.add_argument("--count", type=int, required=True, help="Number of authentication runs (required)")
    load_p.add_argument("--interval-ms", type=int, required=True, help="Interval between run starts in ms (required)")
    load_p.add_argument("--out", required=True, help="Output CSV path (required)")
    load_p.add_argument("--with-write", action="store_true", help="Include 2E write request after each authentication")

    args = parser.parse_args()

    if args.subcommand == "selftest":
        cmd_selftest()
    elif args.subcommand == "mkcerts":
        cmd_mkcerts(args.out, args.ecu_pk, args.alg, args.days)
    elif args.subcommand == "auth":
        cmd_auth(args)
    elif args.subcommand == "negative":
        cmd_negative(args)
    elif args.subcommand == "load":
        cmd_load(args)

if __name__ == "__main__":
    main()
