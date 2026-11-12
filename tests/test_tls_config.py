"""TLS configuration probe (CWE-327) — pure classifier + real local-server probe."""

from __future__ import annotations

import datetime as _dt
import socket
import ssl
import threading

import pytest

from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule
from scanner.tls_probe import TlsInfo, probe_tls, weaknesses


# --------------------------------------------------------- pure classifier
def _info(**kw) -> TlsInfo:
    base = dict(host="h", port=443, reachable=True, weak_protocols=(), negotiated_cipher=None)
    base.update(kw)
    return TlsInfo(**base)  # type: ignore[arg-type]


def test_deprecated_tls_versions_are_medium() -> None:
    # TLS 1.0/1.1 are deprecated (RFC 8996) and fail PCI DSS, but exploiting them needs a
    # downgraded CBC session; Tenable, Qualys and ASV scans rate them Medium. Rating them
    # High made every Cloudflare-default site read "High risk" on this alone.
    ws = weaknesses(_info(weak_protocols=("TLSv1", "TLSv1.1")))
    assert any(w.kind == "weak-protocol" and w.severity == "medium" for w in ws)
    assert "TLSv1" in ws[0].detail


def test_sslv3_is_high() -> None:
    # SSLv3 is broken outright (POODLE) and stays High.
    ws = weaknesses(_info(weak_protocols=("SSLv3", "TLSv1")))
    assert any(w.kind == "weak-protocol" and w.severity == "high" for w in ws)


def test_weak_cipher_is_medium() -> None:
    ws = weaknesses(_info(negotiated_cipher="ECDHE-RSA-RC4-SHA"))
    assert any(w.kind == "weak-cipher" and w.severity == "medium" for w in ws)


def test_3des_cipher_flagged() -> None:
    assert any(w.kind == "weak-cipher" for w in weaknesses(_info(negotiated_cipher="DES-CBC3-SHA")))


def test_strong_config_is_clean() -> None:
    assert weaknesses(_info(negotiated_protocol="TLSv1.3",
                            negotiated_cipher="TLS_AES_256_GCM_SHA384")) == []


# --------------------------------------------------------- scope enforcement
async def test_probe_is_scope_guarded() -> None:
    from scanner.scope import ScopeError

    scope = ScopeManager(
        ScopeConfig(rules=(ScopeRule(host="allowed.example", schemes=frozenset({"https"})),)),
        audit=AuditLog(),
    )
    with pytest.raises(ScopeError):
        await probe_tls(scope, "evil.example", 443)


# --------------------------------------------------------- real local TLS server
def _self_signed_cert(tmp_path):  # type: ignore[no-untyped-def]
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = _dt.datetime.now(_dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(days=1))
        .not_valid_after(now + _dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "c.pem", tmp_path / "k.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    return str(cert_path), str(key_path)


async def test_probe_reads_modern_server(tmp_path) -> None:  # type: ignore[no-untyped-def]
    cert_path, key_path = _self_signed_cert(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # modern-only server

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve() -> None:
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except (TimeoutError, OSError):
                continue
            try:
                with ctx.wrap_socket(conn, server_side=True):
                    pass
            except OSError:
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        scope = ScopeManager(
            ScopeConfig(rules=(ScopeRule(
                host="127.0.0.1", schemes=frozenset({"https"}), ports=frozenset({port}),
            ),)),
            audit=AuditLog(),
        )
        scope.authorize("127.0.0.1", authorized_by="test")
        info = await probe_tls(scope, "127.0.0.1", port, timeout=5)
        assert info is not None
        assert info.reachable is True
        assert info.negotiated_protocol in {"TLSv1.2", "TLSv1.3"}
        # A modern-only server must not accept deprecated versions.
        assert info.weak_protocols == ()
        # Its default cipher is strong → classifier stays quiet.
        assert weaknesses(info) == []
    finally:
        stop.set()
        t.join(timeout=3)
        srv.close()


async def test_probe_unreachable_port_is_graceful() -> None:
    scope = ScopeManager(
        ScopeConfig(rules=(ScopeRule(
            host="127.0.0.1", schemes=frozenset({"https"}), ports=frozenset({1}),
        ),)),
        audit=AuditLog(),
    )
    scope.authorize("127.0.0.1", authorized_by="test")
    info = await probe_tls(scope, "127.0.0.1", 1, timeout=2)
    assert info is not None and info.reachable is False and info.weak_protocols == ()
