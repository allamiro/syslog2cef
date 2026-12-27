"""Certificates and verification for ``--listen tls:`` and ``--send tls://``.

Nothing is assumed about a certificate authority: the files and the degree of
verification come from the caller. The contexts are built from
``ssl.SSLContext`` and not from ``ssl.create_default_context``, whose checks
differ between Python versions.
"""

from __future__ import annotations

import ssl
from typing import Optional

# What a sender checks: the certificate chain and the host name, the chain
# only, or nothing.
VERIFY_CHOICES = ("full", "ca", "none")


def _no_password() -> str:
    # Without this OpenSSL asks on the terminal, which a service does not have.
    raise ValueError("the private key is encrypted; give a key without a passphrase")


def _reason(exc: Exception) -> str:
    if isinstance(exc, ssl.SSLError):
        if exc.reason == "KEY_VALUES_MISMATCH":
            return "the private key does not belong to the certificate"
        return "no usable PEM data" + (f" ({exc.reason})" if exc.reason else "")
    return getattr(exc, "strerror", None) or str(exc)


def _check_readable(option: str, name: str) -> None:
    # The errors of the ssl module do not say which file they are about.
    try:
        with open(name, "rb"):
            pass
    except OSError as exc:
        raise ValueError(f"{option} {name}: {exc.strerror or exc}") from exc


def _load_certificate(context: ssl.SSLContext, side: str, cert: str, key: Optional[str]) -> None:
    _check_readable(f"--{side}-cert", cert)
    if key is not None:
        _check_readable(f"--{side}-key", key)
    else:
        with open(cert, "rb") as handle:
            text = handle.read()
        if b"-----BEGIN CERTIFICATE-----" in text and b"PRIVATE KEY-----" not in text:
            raise ValueError(f"--{side}-cert {cert}: holds no private key; name the file of the key with --{side}-key")
    try:
        context.load_cert_chain(cert, key, password=_no_password)
    except (OSError, ValueError) as exc:
        files = f"--{side}-cert {cert}" + (f", --{side}-key {key}" if key is not None else "")
        raise ValueError(f"{files}: {_reason(exc)}") from exc


def _load_ca(context: ssl.SSLContext, option: str, name: str) -> None:
    _check_readable(option, name)
    try:
        context.load_verify_locations(cafile=name)
    except (OSError, ValueError) as exc:
        raise ValueError(f"{option} {name}: {_reason(exc)}") from exc
    # The file may name an intermediate authority without its root.
    context.verify_flags |= getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)


def _context(protocol: int) -> ssl.SSLContext:
    context = ssl.SSLContext(protocol)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.options |= ssl.OP_NO_COMPRESSION | getattr(ssl, "OP_NO_RENEGOTIATION", 0)
    # Python 3.9 and 3.10 ask OpenSSL 3 to take a connection that just ends
    # for one that was closed properly. Then nobody could tell a message that
    # was cut on the way from a whole one.
    context.options &= ~getattr(ssl, "OP_IGNORE_UNEXPECTED_EOF", 0)
    return context


def server_context(cert: str, key: Optional[str] = None, ca: Optional[str] = None) -> ssl.SSLContext:
    """The TLS settings of a receiver.

    ``cert`` holds its certificate, followed by any intermediate ones, and the
    private key unless ``key`` names another file. With ``ca`` a sender must
    present a certificate issued by one of the authorities in that file;
    without it senders are not asked for one.
    """
    context = _context(ssl.PROTOCOL_TLS_SERVER)
    _load_certificate(context, "listen", cert, key)
    if ca is not None:
        _load_ca(context, "--listen-ca", ca)
        context.verify_mode = ssl.CERT_REQUIRED
    return context


def client_context(
    ca: Optional[str] = None, verify: str = "full", cert: Optional[str] = None, key: Optional[str] = None,
) -> ssl.SSLContext:
    """The TLS settings of a sender.

    ``ca`` holds the authorities to trust instead of those of the system.
    ``verify`` is one of :data:`VERIFY_CHOICES`. ``cert`` and ``key`` identify
    this sender to a destination that asks for a certificate.
    """
    if verify not in VERIFY_CHOICES:
        raise ValueError(f"--send-verify must be one of {', '.join(VERIFY_CHOICES)} (got {verify!r})")
    if verify == "none" and ca is not None:
        raise ValueError("--send-ca has no effect with --send-verify none; remove one of them")
    if key is not None and cert is None:
        raise ValueError("--send-key requires --send-cert")
    if verify == "ca" and ca is None:
        # Any certificate of any public authority would pass, for any host.
        raise ValueError("--send-verify ca requires --send-ca FILE: without the host name, only your own authority tells the destination from others")
    context = _context(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = verify == "full"
    if getattr(ssl, "HAS_NEVER_CHECK_COMMON_NAME", False):
        # The name must be among the subject alternative names. OpenSSL 4
        # refuses the common name by itself; older ones would accept it.
        context.hostname_checks_common_name = False
    if verify == "none":
        context.verify_mode = ssl.CERT_NONE
    elif ca is not None:
        _load_ca(context, "--send-ca", ca)
    else:
        context.load_default_certs(ssl.Purpose.SERVER_AUTH)
    if cert is not None:
        _load_certificate(context, "send", cert, key)
    return context


__all__ = ["VERIFY_CHOICES", "client_context", "server_context"]
