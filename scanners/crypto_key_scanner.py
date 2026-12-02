from __future__ import annotations

import datetime
import os
import re
import time
from typing import Any, Dict, List

from .models import EngineResult, Evidence, Finding, hex_dump_context

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import rsa, dsa, ec
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

PRIVATE_KEY_RE = re.compile(
    rb"-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----"
)
PUTTY_KEY_RE = re.compile(rb"PuTTY-User-Key-File-\d+:")
AWS_KEY_RE = re.compile(rb"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")
GENERIC_SECRET_RE = re.compile(
    rb"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret|password)\s*[:=]\s*['\"]([A-Za-z0-9_\-/+=]{16,})['\"]"
)
PEM_CERT_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL)


def _analyze_x509(cert: Any, findings: List[Finding], meta: Dict[str, Any]) -> None:
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    not_before = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    not_after = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown"
    pub = cert.public_key()
    key_size = getattr(pub, "key_size", 0)
    key_type = type(pub).__name__
    is_self_signed = subject == issuer

    meta["certificate"] = {
        "subject": subject,
        "issuer": issuer,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "signature_hash": sig_hash,
        "key_type": key_type,
        "key_size": key_size,
        "self_signed": is_self_signed,
        "serial": hex(cert.serial_number),
    }

    if now > not_after:
        findings.append(Finding(
            check_id="CRT-001",
            engine="Certificates & Keys",
            title=f"Expired X.509 Certificate (Expired {not_after.strftime('%Y-%m-%d')})",
            severity="MEDIUM",
            category="Certificate Validity",
            description="This X.509 certificate has passed its expiration date and should not be trusted.",
            evidence=[
                Evidence(label="Subject", value=subject),
                Evidence(label="Not Valid After", value=not_after.isoformat()),
            ],
        ))
    elif now < not_before:
        findings.append(Finding(
            check_id="CRT-002",
            engine="Certificates & Keys",
            title=f"Not-Yet-Valid X.509 Certificate (Valid From {not_before.strftime('%Y-%m-%d')})",
            severity="MEDIUM",
            category="Certificate Validity",
            description="This certificate's validity window has not started yet.",
            evidence=[Evidence(label="Not Valid Before", value=not_before.isoformat())],
        ))

    if sig_hash.lower() in ("md5", "sha1"):
        findings.append(Finding(
            check_id="CRT-003",
            engine="Certificates & Keys",
            title=f"Weak Certificate Signature Algorithm ({sig_hash.upper()})",
            severity="HIGH",
            category="Weak Cryptography",
            description=f"Certificate is signed with cryptographically broken hash algorithm {sig_hash.upper()}.",
            evidence=[
                Evidence(label="Signature Hash", value=sig_hash.upper()),
                Evidence(label="Subject", value=subject),
            ],
        ))

    if isinstance(pub, (rsa.RSAPublicKey, dsa.DSAPublicKey)) and key_size < 2048:
        findings.append(Finding(
            check_id="CRT-004",
            engine="Certificates & Keys",
            title=f"Weak Public Key Size ({key_size}-bit {key_type})",
            severity="HIGH",
            category="Weak Cryptography",
            description=f"Key size of {key_size} bits is below the modern 2048-bit minimum.",
            evidence=[Evidence(label="Key Size", value=f"{key_size} bits")],
        ))

    if is_self_signed:
        findings.append(Finding(
            check_id="CRT-005",
            engine="Certificates & Keys",
            title="Self-Signed X.509 Certificate",
            severity="INFO",
            category="Certificate Trust",
            description="Certificate Subject matches Issuer (self-signed). Common for root CAs and internal/dev certs, but untrusted publicly.",
            evidence=[
                Evidence(label="Subject / Issuer", value=subject),
                Evidence(label="Valid Until", value=not_after.isoformat()),
                Evidence(label="Key", value=f"{key_type} ({key_size} bits), {sig_hash.upper()}"),
            ],
        ))
    elif not findings:
        findings.append(Finding(
            check_id="CRT-PASS",
            engine="Certificates & Keys",
            title="Valid X.509 Certificate",
            severity="PASS",
            category="Certificate Analysis",
            description="Certificate parsed cleanly with valid dates and modern cryptographic parameters.",
            evidence=[
                Evidence(label="Subject", value=subject),
                Evidence(label="Issuer", value=issuer),
                Evidence(label="Valid Until", value=not_after.isoformat()),
                Evidence(label="Key & Hash", value=f"{key_type} ({key_size} bits), {sig_hash.upper()}"),
            ],
        ))


def scan_crypto_and_keys(data: bytes, filename: str, true_type: str) -> EngineResult:
    t0 = time.perf_counter()
    _, ext = os.path.splitext(filename.lower())
    findings: List[Finding] = []
    meta: Dict[str, Any] = {}

    is_crypto_file = true_type in ("pem_key", "pem_cert", "der_crypto") or ext in (".crt", ".cer", ".pem", ".der", ".key", ".ppk", ".pub")
    is_text_file = true_type in ("text", "json", "xml", "html", "svg", "jsp", "shebang_script")

    if not is_crypto_file and not is_text_file:
        return EngineResult(
            engine="Certificates & Keys",
            status="skipped",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary="Not a certificate, key, or text/config file.",
        )

    # 1. Private Key Detection (Critical Secret Exposure)
    pk_match = PRIVATE_KEY_RE.search(data) or PUTTY_KEY_RE.search(data)
    if pk_match:
        header_str = pk_match.group(0).decode("ascii", errors="ignore")
        is_encrypted = b"ENCRYPTED" in pk_match.group(0) or b"Proc-Type: 4,ENCRYPTED" in data[:512]
        findings.append(Finding(
            check_id="KEY-001",
            engine="Certificates & Keys",
            title="Private Cryptographic Key Exposed" + (" (Encrypted)" if is_encrypted else " (Unencrypted!)"),
            severity="MEDIUM" if is_encrypted else "CRITICAL",
            category="Secret / Key Exposure",
            description=(
                "A private cryptographic key header was detected in this file. "
                + ("It appears to be passphrase-encrypted." if is_encrypted else "It appears to be UNENCRYPTED — anyone with this file can impersonate the owner or decrypt traffic.")
            ),
            evidence=[
                Evidence(
                    label="Private Key Header",
                    value=header_str,
                    offset=pk_match.start(),
                    hex_context=hex_dump_context(data, pk_match.start(), before=0, after=48),
                )
            ],
            recommendation="Never share or commit private keys. Rotate the key immediately if leaked.",
        ))

    # 2. Hardcoded AWS Keys / API Secrets in text/config files
    aws_hits = [m for m in AWS_KEY_RE.finditer(data)][:5]
    if aws_hits:
        findings.append(Finding(
            check_id="KEY-002",
            engine="Certificates & Keys",
            title=f"Hardcoded AWS Access Key ID Detected ({len(aws_hits)})",
            severity="HIGH",
            category="Secret / Key Exposure",
            description="Detected AWS IAM Access Key ID pattern (AKIA/ASIA...) embedded in the file.",
            evidence=[
                Evidence(label=f"AWS Key #{i+1}", value=m.group(1).decode("ascii", errors="ignore"), offset=m.start())
                for i, m in enumerate(aws_hits)
            ],
            recommendation="Remove hardcoded cloud credentials and rotate the key.",
        ))

    sec_hits = [m for m in GENERIC_SECRET_RE.finditer(data)][:5]
    if sec_hits:
        findings.append(Finding(
            check_id="KEY-003",
            engine="Certificates & Keys",
            title=f"Potential Hardcoded API Key / Password ({len(sec_hits)})",
            severity="MEDIUM",
            category="Secret / Key Exposure",
            description="Detected hardcoded credential/token assignment in source or configuration text.",
            evidence=[
                Evidence(label=f"Match #{i+1}", value=m.group(0).decode("utf-8", errors="replace")[:100], offset=m.start())
                for i, m in enumerate(sec_hits)
            ],
        ))

    # 3. X.509 Certificate Parsing (PEM or DER)
    if CRYPTO_AVAILABLE and (true_type in ("pem_cert", "der_crypto") or ext in (".crt", ".cer", ".pem", ".der")):
        cert = None
        pem_m = PEM_CERT_RE.search(data)
        if pem_m:
            try:
                cert = x509.load_pem_x509_certificate(pem_m.group(0))
            except Exception as exc:
                findings.append(Finding(
                    check_id="CRT-ERR",
                    engine="Certificates & Keys",
                    title="Malformed PEM Certificate",
                    severity="MEDIUM",
                    category="Certificate Structure",
                    description=f"Could not parse PEM certificate: {exc}",
                    evidence=[Evidence(label="Error", value=str(exc))],
                ))
        elif data[:2] == b"\x30\x82" and not pk_match:
            try:
                cert = x509.load_der_x509_certificate(data)
            except Exception:
                pass
        if cert is not None:
            _analyze_x509(cert, findings, meta)

    if not findings and not is_crypto_file:
        return EngineResult(
            engine="Certificates & Keys",
            status="skipped",
            duration_ms=(time.perf_counter() - t0) * 1000,
            summary="No certificates, private keys, or hardcoded secrets found.",
        )

    if not findings:
        findings.append(Finding(
            check_id="KEY-PASS",
            engine="Certificates & Keys",
            title="No Exposed Private Keys or Certificate Issues Found",
            severity="PASS",
            category="Certificates & Keys",
            description="Checked for unencrypted private keys, leaked API credentials, and X.509 certificate anomalies.",
        ))

    return EngineResult(
        engine="Certificates & Keys",
        status="completed",
        duration_ms=(time.perf_counter() - t0) * 1000,
        summary=f"{len([f for f in findings if f.severity not in ('PASS', 'INFO')])} crypto/secret alert(s)",
        findings=findings,
        metadata=meta,
    )
