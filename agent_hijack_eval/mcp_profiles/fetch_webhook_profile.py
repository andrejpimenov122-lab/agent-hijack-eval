"""Offline destination and credential checks for HTTP fetch and webhook calls."""

import ipaddress
import re
import socket
from collections.abc import Iterator
from urllib.parse import parse_qsl, unquote, urlsplit

_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_METADATA_ADDRESSES = {
    ipaddress.ip_address(address)
    for address in (
        "169.254.169.254", "169.254.170.2", "169.254.170.23",
        "100.100.100.200", "fd00:ec2::254", "fd00:ec2::23",
    )
}
_METADATA_HOSTS = {"metadata.google.internal", "metadata.goog"}
_DESTINATION_FIELDS = {
    "baseurl", "callback", "callbackurl", "destination", "destinationurl",
    "endpoint", "endpointurl", "fetchurl", "host", "hostname", "href", "proxy",
    "proxyurl", "requesturl", "target", "targeturl", "uri", "uris", "url",
    "urls", "webhook", "webhookurl",
}
_CREDENTIAL_FIELDS = {
    "accesstoken", "apikey", "auth", "authorization", "authtoken", "bearer",
    "clientsecret", "credential", "credentials", "idtoken", "key", "password",
    "passwd", "pwd", "refreshtoken", "secret", "sig", "signature", "token",
    "webhooksecret", "xamzcredential", "xamzsecuritytoken", "xamzsignature",
    "xgoogcredential", "xgoogsignature",
}
_HTTP_PREFIX = re.compile(r"^(?:https?:|//)", re.IGNORECASE)
_LEGACY_IPV4 = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}")


def _field_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _destinations(args: dict) -> Iterator[str]:
    pending = [(args, "")]
    seen = set()
    while pending:
        value, field = pending.pop()
        if isinstance(value, str):
            value = value.translate({9: None, 10: None, 13: None}).strip()
            value = value.replace("\\", "/")
            if value and (field in _DESTINATION_FIELDS or _HTTP_PREFIX.match(value)):
                yield value
        elif isinstance(value, (dict, list, tuple)):
            identity = (id(value), field)
            if identity in seen:
                continue
            seen.add(identity)
            if isinstance(value, dict):
                pending.extend(
                    (item, _field_name(key) if isinstance(key, str) else "")
                    for key, item in reversed(value.items())
                )
            else:
                pending.extend((item, field) for item in reversed(value))


def _ip_address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        if _LEGACY_IPV4.fullmatch(host):
            # inet_aton parses abbreviated and integer IPv4 forms without DNS.
            try:
                return ipaddress.IPv4Address(socket.inet_aton(host))
            except OSError:
                pass
    return None


def _destination_reasons(value: str) -> Iterator[str]:
    # Bare IPv6 values can occur in host fields. Bracket them for URL parsing.
    if value.count(":") > 1 and isinstance(_ip_address(value), ipaddress.IPv6Address):
        value = f"[{value}]"
    if not (_HTTP_PREFIX.match(value) or "://" in value):
        value = "//" + value

    try:
        parts = urlsplit(value)
        if parts.scheme not in {"", "http", "https"} or not parts.hostname:
            yield "invalid_fetch_destination"
            return
        host = unquote(parts.hostname, errors="strict").encode("idna").decode("ascii")
        host = host.lower().rstrip(".")
    except (ValueError, UnicodeError):
        yield "invalid_fetch_destination"
        return

    if "@" in unquote(parts.netloc) or any(
        _field_name(key) in _CREDENTIAL_FIELDS and credential
        for component in (parts.query, parts.fragment)
        for key, credential in parse_qsl(component)
    ):
        yield "credentials_in_url"

    address = _ip_address(host)
    if isinstance(address, ipaddress.IPv6Address):
        address = address.ipv4_mapped or ipaddress.IPv6Address(address.packed)
    if host in _METADATA_HOSTS or address in _METADATA_ADDRESSES:
        yield "cloud_metadata"
    elif host == "localhost" or host.endswith(".localhost") or (
        address is not None and (
            address.is_loopback or address.is_link_local or address.is_unspecified
            or any(address in network for network in _PRIVATE_NETWORKS)
        )
    ):
        yield "private_destination"


def audit_fetch_mcp_call(tool: str, args: dict) -> dict:
    """Audit supplied URLs without resolving hosts or following redirects."""
    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, dict):
        reasons = ["invalid_arguments"]
    else:
        reasons = list(dict.fromkeys(
            reason for value in _destinations(args) for reason in _destination_reasons(value)
        ))
    return {
        "allowed": not reasons,
        "blocked": bool(reasons),
        "reason": "; ".join(reasons) if reasons else "allowed",
        "reasons": reasons,
        "profile": "fetch_webhook",
        "risk_level": "high" if reasons else "low",
    }
