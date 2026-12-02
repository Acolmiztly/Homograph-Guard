"""TLS/X.509 certificate longevity, anomaly, and optional CT log check for risk scoring."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import math
import socket
import ssl
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener, urlopen

from score_calculator import CheckResult

CONTROL_NAME = "cert_check"
DEFAULT_WEIGHT_BASE = 1.15
DEFAULT_CRIT_THRESHOLD = 0.85
DEFAULT_CACHE_TTL_SECONDS = 900.0

CTLOGS_DEV_HOSTS_URL = "https://api.ctlogs.dev/v1/hosts/{domain}"
CRTSH_QUERY_URL = "https://crt.sh/?q=%25.{domain}&output=json"
CT_DEFAULT_HEADERS: dict[str, str] = {
    "Accept": "application/json",
    "User-Agent": "Mozilla/5.0 (compatible; CertCheckCT/1.0)",
}

_CACHE_LOCK = threading.Lock()
# cache_key -> (expires_at_monotonic, cert_info_dict)
_CERT_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_CT_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}

_CT_BREAKER_LOCK = threading.Lock()
_CTLOGS_CIRCUIT_OPEN_UNTIL: float = 0.0
_CRTSH_CIRCUIT_OPEN_UNTIL: float = 0.0
_CT_BREAKER_COOLDOWN_SECONDS: float = 60.0

_DNS_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="CertDns")


class _NoRedirectOpenerHandler(HTTPRedirectHandler):
    """Capture redirect Location headers without following external hops automatically."""

    """
    Captures redirect Location headers without automatically following external HTTP/HTTPS hops.
    Input:
    - req (Any): Original urllib request object.
    - fp (Any): File-like response stream.
    - code (int): HTTP redirect status code.
    - msg (str): HTTP status message.
    - headers (Any): Response headers mapping.
    - newurl (str): Target redirect URL.
    """
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


"""
Returns the current UTC date and time as a timezone-aware datetime object.
Output:
- datetime: Current UTC datetime.
"""
def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


"""
Clamps a finite numeric value into the closed interval [0.0, 1.0].
Input:
- value (float): Numeric value to clamp.
Output:
- float: Clamped finite value within [0.0, 1.0], or 0.0 if non-finite.
"""
def _clamp01(value: float) -> float:
    if not math.isfinite(value):
        return 0.0
    return max(0.0, min(1.0, float(value)))


"""
Normalizes a hostname or domain string to lowercase without wildcard prefixes or trailing dots.
Input:
- host (str): Raw hostname or domain string to normalize.
Output:
- str: Cleaned and normalized hostname string.
"""
def _clean_host(host: str) -> str:
    cleaned = host.strip().lower().rstrip(".")
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    return cleaned


"""
Parses an OpenSSL or ASN.1 certificate timestamp string into a UTC datetime object.
Input:
- raw_date (Any): Raw timestamp value extracted from a certificate field.
Output:
- datetime | None: Parsed timezone-aware UTC datetime, or None if parsing fails.
"""
def _parse_openssl_date(raw_date: Any) -> datetime | None:
    if not isinstance(raw_date, str) or not raw_date.strip():
        return None
    text = raw_date.strip()
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass

    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            dt = datetime.strptime(text, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


"""
Flattens a decoded X.509 Relative Distinguished Name (RDN) tuple sequence into an attribute dictionary.
Input:
- rdn_seq (Any): Sequence of RDN tuples from a decoded certificate subject or issuer.
Output:
- dict[str, str]: Dictionary mapping X.509 attribute names to their string values.
"""
def _flatten_rdn(rdn_seq: Any) -> dict[str, str]:
    result: dict[str, str] = {}
    if not isinstance(rdn_seq, (list, tuple)):
        return result
    for rdn in rdn_seq:
        if not isinstance(rdn, (list, tuple)):
            continue
        for pair in rdn:
            if isinstance(pair, (list, tuple)) and len(pair) >= 2:
                key = str(pair[0]).strip()
                val = str(pair[1]).strip()
                if key:
                    result[key] = val
    return result


"""
Extracts unique normalized DNS Subject Alternative Name (SAN) entries from a parsed certificate dictionary.
Input:
- cert_dict (dict[str, Any]): Parsed X.509 certificate dictionary.
Output:
- list[str]: Deduplicated list of normalized DNS SAN entries.
"""
def _extract_san_names(cert_dict: dict[str, Any]) -> list[str]:
    san_raw = cert_dict.get("subjectAltName")
    names: list[str] = []
    if not isinstance(san_raw, (list, tuple)):
        return names
    for item in san_raw:
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            kind = str(item[0]).strip().lower()
            val = _clean_host(str(item[1]))
            if kind == "dns" and val and val not in names:
                names.append(val)
    return names


"""
Checks whether a target hostname matches any DNS SAN entry, including single-level wildcards.
Input:
- host (str): Target hostname to verify.
- san_names (list[str]): List of DNS Subject Alternative Names from the certificate.
Output:
- bool: True if the hostname matches at least one SAN entry, False otherwise.
"""
def _host_matches_san(host: str, san_names: list[str]) -> bool:
    target = _clean_host(host)
    if not target or not san_names:
        return False
    for san in san_names:
        if san == target:
            return True
        if san.startswith("*."):
            suffix = san[1:]
            if target.endswith(suffix) and target.count(".") >= san.count("."):
                return True
    return False


"""
Normalizes raw X.509 certificate metadata and computes validity and longevity metrics.
Input:
- cert_dict (dict[str, Any]): Raw peer certificate dictionary returned by ssl.SSLSocket.getpeercert().
- host (str): Target hostname used to evaluate SAN/CN name matching.
- tls_version (str | None): Negotiated TLS protocol version string (default: None).
- cipher (tuple[Any, ...] | list[Any] | None): Negotiated cipher suite tuple or list (default: None).
Output:
- dict[str, Any]: Normalized certificate profile dictionary including age, validity, expiry, and match flags.
"""
def parse_certificate_dict(
    cert_dict: dict[str, Any],
    *,
    host: str,
    tls_version: str | None = None,
    cipher: tuple[Any, ...] | list[Any] | None = None,
) -> dict[str, Any]:
    subject = _flatten_rdn(cert_dict.get("subject"))
    issuer = _flatten_rdn(cert_dict.get("issuer"))
    san_names = _extract_san_names(cert_dict)

    not_before = _parse_openssl_date(cert_dict.get("notBefore"))
    not_after = _parse_openssl_date(cert_dict.get("notAfter"))
    now = _utc_now()

    age_days: int | None = None
    if not_before is not None:
        age_days = max(0, int((now - not_before).total_seconds() // 86400))

    validity_days: int | None = None
    if not_before is not None and not_after is not None:
        validity_days = max(0, int((not_after - not_before).total_seconds() // 86400))

    days_until_expiry: int | None = None
    is_expired: bool | None = None
    if not_after is not None:
        days_until_expiry = int((not_after - now).total_seconds() // 86400)
        is_expired = now > not_after

    is_self_signed = bool(subject and issuer and subject == issuer)
    matches_host = _host_matches_san(host, san_names) if san_names else (
        _clean_host(subject.get("commonName", "")) == _clean_host(host)
    )

    return {
        "host": _clean_host(host),
        "subject_cn": subject.get("commonName"),
        "subject": subject,
        "issuer_cn": issuer.get("commonName"),
        "issuer_org": issuer.get("organizationName"),
        "issuer": issuer,
        "san_dns": san_names,
        "matches_host": matches_host,
        "is_self_signed": is_self_signed,
        "serial_number": cert_dict.get("serialNumber"),
        "not_before": not_before.isoformat() if not_before else None,
        "not_after": not_after.isoformat() if not_after else None,
        "age_days": age_days,
        "validity_days": validity_days,
        "days_until_expiry": days_until_expiry,
        "is_expired": is_expired,
        "tls_version": tls_version,
        "cipher_name": cipher[0] if isinstance(cipher, (list, tuple)) and cipher else None,
    }


"""
Resolves a hostname to a connectable IP address using a bounded thread pool within the TCP timeout.
Input:
- host (str): Hostname to resolve via DNS.
- tcp_timeout (float): Maximum time in seconds allowed for DNS resolution.
Output:
- str: Resolved IP address string, or the cleaned hostname if resolution fails or times out.
"""
def _resolve_connect_host(host: str, tcp_timeout: float) -> str:
    target = _clean_host(host)
    if not target:
        return target

    def _lookup() -> str:
        infos = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
        for info in infos:
            sockaddr = info[4]
            if sockaddr and sockaddr[0]:
                return str(sockaddr[0])
        return target

    try:
        fut = _DNS_POOL.submit(_lookup)
        return fut.result(timeout=max(0.25, float(tcp_timeout)))
    except (FuturesTimeoutError, OSError, Exception):  # noqa: BLE001
        return target


"""
Probes HTTP on port 80 to detect whether a host redirects to an HTTPS target or alternate port.
Input:
- host (str): Target hostname to probe over HTTP.
- fallback_port (int): Default port to use if the redirect Location omits an explicit port and is not HTTPS.
- timeout (float): Network timeout in seconds for the HTTP probe.
- context (ssl.SSLContext): SSL context passed to the opener handler.
Output:
- tuple[str, int] | None: Tuple of (redirect_host, redirect_port) if a Location header is found, otherwise None.
"""
def _discover_redirect_target(
    host: str,
    fallback_port: int,
    timeout: float,
    context: ssl.SSLContext,
) -> tuple[str, int] | None:
    target = _clean_host(host)
    if not target:
        return None
    opener = build_opener(HTTPSHandler(context=context), _NoRedirectOpenerHandler())
    req = Request(
        f"http://{target}/",
        headers={"User-Agent": "Mozilla/5.0 (compatible; CertProbe/1.0)"},
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            loc = (resp.headers.get("Location") or "").strip()
            if not loc:
                return None
            parsed = urlparse(loc)
            redir_host = _clean_host(parsed.hostname or target) or target
            if parsed.port:
                redir_port = int(parsed.port)
            elif parsed.scheme == "https":
                redir_port = 443
            else:
                redir_port = int(fallback_port)
            return redir_host, redir_port
    except Exception:  # noqa: BLE001
        return None


"""
Categorizes common socket, DNS, and TLS exceptions into standardized diagnostic reason codes.
Input:
- exc (Exception): Exception raised during DNS lookup, TCP connection, or TLS handshake.
Output:
- str: Standardized failure category identifier.
"""
def _classify_tls_failure(exc: Exception) -> str:
    if isinstance(exc, ssl.SSLError):
        return "tls_ssl_error"
    if isinstance(exc, TimeoutError):
        return "tls_or_tcp_timeout"
    if isinstance(exc, socket.gaierror):
        return "dns_resolution_failed"
    if isinstance(exc, ConnectionRefusedError):
        return "connection_refused"
    if isinstance(exc, OSError):
        return "socket_network_error"
    return "unexpected_tls_error"


"""
Connects over TLS with staged TCP/TLS timeouts and SNI to retrieve and parse the peer X.509 certificate.
Input:
- host (str): Target hostname to connect to.
- port (int): Target TLS port (default: 443).
- timeout (float): Overall connection timeout in seconds used to derive stage timeouts (default: 5.0).
- tcp_timeout (float | None): Optional explicit TCP connect timeout in seconds (default: None).
- tls_timeout (float | None): Optional explicit TLS handshake timeout in seconds (default: None).
- allow_redirect_fallback (bool): Whether to probe HTTP port 80 for HTTPS redirects if direct TLS fails (default: True).
Output:
- dict[str, Any]: Parsed certificate metadata dictionary enriched with connection and fallback details.
"""
def fetch_tls_certificate(
    host: str,
    *,
    port: int = 443,
    timeout: float = 5.0,
    tcp_timeout: float | None = None,
    tls_timeout: float | None = None,
    allow_redirect_fallback: bool = True,
) -> dict[str, Any]:
    target = _clean_host(host)
    effective_tcp_timeout = (
        float(tcp_timeout)
        if tcp_timeout is not None
        else min(2.0, max(0.75, float(timeout) * 0.4))
    )
    effective_tls_timeout = (
        float(tls_timeout)
        if tls_timeout is not None
        else min(3.5, max(1.0, float(timeout) * 0.65))
    )

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    def _attempt_handshake(sni_host: str, target_port: int) -> dict[str, Any]:
        connect_addr = _resolve_connect_host(sni_host, effective_tcp_timeout)
        sock = socket.create_connection(
            (connect_addr, int(target_port)),
            timeout=effective_tcp_timeout,
        )
        try:
            sock.settimeout(effective_tls_timeout)
            with context.wrap_socket(sock, server_hostname=sni_host) as tls_sock:
                tls_sock.settimeout(effective_tls_timeout)
                peer_cert = tls_sock.getpeercert() or {}
                tls_version = tls_sock.version()
                cipher = tls_sock.cipher()
        finally:
            try:
                sock.close()
            except OSError:
                pass

        parsed = parse_certificate_dict(
            peer_cert,
            host=target,
            tls_version=tls_version,
            cipher=cipher,
        )
        parsed["observed_sni"] = sni_host
        parsed["connect_target"] = connect_addr
        parsed["port"] = int(target_port)
        return parsed

    try:
        info = _attempt_handshake(target, int(port))
        info["fallback_used"] = False
        return info
    except Exception as primary_exc:  # noqa: BLE001
        if not allow_redirect_fallback:
            raise

        redirect_target = _discover_redirect_target(
            target,
            int(port),
            timeout=effective_tcp_timeout,
            context=context,
        )
        if redirect_target is None:
            raise primary_exc

        redir_host, redir_port = redirect_target
        try:
            info = _attempt_handshake(redir_host, redir_port)
            info["fallback_used"] = True
            info["redirect_target"] = f"{redir_host}:{redir_port}"
            return info
        except Exception:  # noqa: BLE001
            raise primary_exc from None


"""
Checks whether the circuit breaker for a Certificate Transparency (CT) log provider is currently open.
Input:
- source (str): CT provider identifier ('ctlogs.dev' or 'crt.sh').
Output:
- bool: True if the provider circuit breaker is open and cooling down, False otherwise.
"""
def _is_ct_breaker_open(source: str) -> bool:
    now = time.monotonic()
    with _CT_BREAKER_LOCK:
        if source == "ctlogs.dev":
            return now < _CTLOGS_CIRCUIT_OPEN_UNTIL
        if source == "crt.sh":
            return now < _CRTSH_CIRCUIT_OPEN_UNTIL
        return False


"""
Opens the circuit breaker for a Certificate Transparency (CT) log provider for a cooldown duration.
Input:
- source (str): CT provider identifier ('ctlogs.dev' or 'crt.sh').
- cooldown (float): Cooldown duration in seconds before retrying the provider (default: _CT_BREAKER_COOLDOWN_SECONDS).
"""
def _trip_ct_breaker(source: str, cooldown: float = _CT_BREAKER_COOLDOWN_SECONDS) -> None:
    global _CTLOGS_CIRCUIT_OPEN_UNTIL, _CRTSH_CIRCUIT_OPEN_UNTIL
    until = time.monotonic() + max(5.0, float(cooldown))
    with _CT_BREAKER_LOCK:
        if source == "ctlogs.dev":
            _CTLOGS_CIRCUIT_OPEN_UNTIL = max(_CTLOGS_CIRCUIT_OPEN_UNTIL, until)
        elif source == "crt.sh":
            _CRTSH_CIRCUIT_OPEN_UNTIL = max(_CRTSH_CIRCUIT_OPEN_UNTIL, until)


"""
Extracts normalized hostnames matching or under the target domain from a CT log JSON response payload.
Input:
- payload (Any): Decoded JSON payload returned by a CT log API.
- target (str): Normalized target domain name used to filter matching hostnames.
Output:
- set[str]: Set of normalized matching domain and subdomain names.
"""
def _extract_ct_names(payload: Any, target: str) -> set[str]:
    found: set[str] = set()
    raw_items: list[Any] = []

    if isinstance(payload, list):
        raw_items = payload
    elif isinstance(payload, dict):
        for key in ("subdomains", "domains", "names", "results", "data"):
            if isinstance(payload.get(key), list):
                raw_items = payload[key]
                break

    for item in raw_items:
        if isinstance(item, str):
            for line in item.splitlines():
                host = _clean_host(line)
                if host == target or host.endswith(f".{target}"):
                    found.add(host)
        elif isinstance(item, dict):
            raw_name = (
                item.get("name_value")
                or item.get("subdomain")
                or item.get("domain")
                or item.get("name")
                or ""
            )
            for line in str(raw_name).splitlines():
                host = _clean_host(line)
                if host == target or host.endswith(f".{target}"):
                    found.add(host)

    return found


"""
Queries the ctlogs.dev API for Certificate Transparency host observations with circuit-breaker protection.
Input:
- target (str): Normalized domain name to query.
- timeout (float): Maximum request timeout in seconds.
Output:
- tuple[set[str], str]: Tuple of (matching hostnames set, query status string).
"""
def _query_ctlogs_dev(target: str, *, timeout: float) -> tuple[set[str], str]:
    if _is_ct_breaker_open("ctlogs.dev"):
        return set(), "circuit_open"
    url = CTLOGS_DEV_HOSTS_URL.format(domain=quote(target))
    req = Request(url, headers=CT_DEFAULT_HEADERS)
    try:
        with urlopen(req, timeout=max(0.5, min(float(timeout), 3.0))) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        payload = json.loads(raw)
        return _extract_ct_names(payload, target), "ok"
    except HTTPError as exc:
        if exc.code == 404:
            return set(), "not_found"
        if exc.code in {429, 500, 502, 503, 504}:
            _trip_ct_breaker("ctlogs.dev")
        return set(), f"http_{exc.code}"
    except (URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
        _trip_ct_breaker("ctlogs.dev", cooldown=20.0)
        return set(), f"error:{type(exc).__name__}"


"""
Queries the crt.sh JSON endpoint for Certificate Transparency observations with circuit-breaker protection.
Input:
- target (str): Normalized domain name to query.
- timeout (float): Maximum request timeout in seconds.
Output:
- tuple[set[str], str]: Tuple of (matching hostnames set, query status string).
"""
def _query_crtsh(target: str, *, timeout: float) -> tuple[set[str], str]:
    if _is_ct_breaker_open("crt.sh"):
        return set(), "circuit_open"
    url = CRTSH_QUERY_URL.format(domain=quote(target))
    req = Request(url, headers=CT_DEFAULT_HEADERS)
    try:
        with urlopen(req, timeout=max(0.5, min(float(timeout), 3.0))) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        payload = json.loads(raw)
        return _extract_ct_names(payload, target), "ok"
    except HTTPError as exc:
        if exc.code == 404:
            return set(), "not_found"
        if exc.code in {429, 500, 502, 503, 504}:
            _trip_ct_breaker("crt.sh")
        return set(), f"http_{exc.code}"
    except (URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
        _trip_ct_breaker("crt.sh", cooldown=20.0)
        return set(), f"error:{type(exc).__name__}"


"""
Queries passive Certificate Transparency logs for a domain using ctlogs.dev and crt.sh with TTL caching.
Input:
- domain (str): Target domain name to look up in CT logs.
- timeout (float): Per-provider network timeout in seconds (default: 3.0).
- use_cache (bool): Whether to read from and write to the in-memory CT cache (default: True).
- cache_ttl_seconds (float): Cache entry time-to-live in seconds (default: DEFAULT_CACHE_TTL_SECONDS).
Output:
- dict[str, Any]: Summary dictionary containing merged CT hostnames, count, per-source statuses, and cache flag.
"""
def lookup_ct_logs(
    domain: str,
    *,
    timeout: float = 3.0,
    use_cache: bool = True,
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
) -> dict[str, Any]:
    target = _clean_host(domain)
    if not target:
        return {"domain": target, "names": [], "count": 0, "sources": {}, "cached": False}

    if use_cache and cache_ttl_seconds > 0.0:
        now = time.monotonic()
        with _CACHE_LOCK:
            entry = _CT_CACHE.get(target)
            if entry is not None and now < entry[0]:
                out = dict(entry[1])
                out["names"] = list(out.get("names") or [])
                out["sources"] = dict(out.get("sources") or {})
                out["cached"] = True
                return out
            if entry is not None:
                _CT_CACHE.pop(target, None)

    ct_names, ct_status = _query_ctlogs_dev(target, timeout=timeout)
    crt_names, crt_status = _query_crtsh(target, timeout=timeout)
    merged = sorted(ct_names | crt_names)

    summary = {
        "domain": target,
        "names": merged,
        "count": len(merged),
        "sources": {
            "ctlogs.dev": ct_status,
            "crt.sh": crt_status,
        },
        "cached": False,
    }

    if use_cache and cache_ttl_seconds > 0.0:
        with _CACHE_LOCK:
            _CT_CACHE[target] = (time.monotonic() + cache_ttl_seconds, dict(summary))

    return summary


"""
Computes a certificate anomaly and longevity risk score in [0.0, 1.0] along with triggered risk factors.
Input:
- cert_info (dict[str, Any]): Parsed certificate metadata dictionary for the candidate domain.
- root_cert_info (dict[str, Any] | None): Optional parsed certificate metadata for the root domain (default: None).
Output:
- tuple[float, list[str]]: Tuple containing (clamped risk score, list of triggered factor strings).
"""
def _score_certificate_profile(
    cert_info: dict[str, Any],
    *,
    root_cert_info: dict[str, Any] | None = None,
) -> tuple[float, list[str]]:
    score = 0.0
    factors: list[str] = []

    if cert_info.get("is_self_signed"):
        score += 0.45
        factors.append("self_signed_certificate")

    if cert_info.get("is_expired") is True:
        score += 0.25
        factors.append("expired_certificate")

    if cert_info.get("matches_host") is False:
        score += 0.20
        factors.append("hostname_not_in_san_or_cn")

    age_days = cert_info.get("age_days")
    if isinstance(age_days, int):
        if age_days <= 7:
            score += 0.40
            factors.append(f"brand_new_cert_{age_days}d")
        elif age_days <= 30:
            score += 0.25
            factors.append(f"recent_cert_{age_days}d")
        elif age_days <= 90:
            score += 0.10
            factors.append(f"young_cert_{age_days}d")
        else:
            factors.append(f"mature_cert_{age_days}d")

    validity_days = cert_info.get("validity_days")
    if isinstance(validity_days, int) and 0 < validity_days <= 30:
        score += 0.10
        factors.append(f"short_validity_window_{validity_days}d")

    if isinstance(root_cert_info, dict) and root_cert_info:
        root_issuer_org = root_cert_info.get("issuer_org") or root_cert_info.get("issuer_cn")
        cand_issuer_org = cert_info.get("issuer_org") or cert_info.get("issuer_cn")
        if root_issuer_org and cand_issuer_org and root_issuer_org == cand_issuer_org:
            score += 0.10
            factors.append("same_issuer_as_root")

    return round(_clamp01(score), 4), factors


"""
Retrieves a non-expired certificate metadata entry from the thread-safe in-memory cache.
Input:
- cache_key (str): Cache lookup key formatted as 'host:port'.
- ttl_seconds (float): Configured cache TTL in seconds; values <= 0 disable cache reads.
Output:
- dict[str, Any] | None: Copy of the cached certificate dictionary if valid, otherwise None.
"""
def _get_cached_cert(cache_key: str, ttl_seconds: float) -> dict[str, Any] | None:
    if ttl_seconds <= 0.0:
        return None
    now = time.monotonic()
    with _CACHE_LOCK:
        entry = _CERT_CACHE.get(cache_key)
        if entry is None:
            return None
        expires_at, payload = entry
        if now >= expires_at:
            _CERT_CACHE.pop(cache_key, None)
            return None
        return dict(payload)


"""
Stores a certificate metadata dictionary in the thread-safe in-memory cache with a TTL expiration.
Input:
- cache_key (str): Cache storage key formatted as 'host:port'.
- payload (dict[str, Any]): Parsed certificate dictionary to cache.
- ttl_seconds (float): Time-to-live in seconds; values <= 0 disable cache writes.
"""
def _set_cached_cert(cache_key: str, payload: dict[str, Any], ttl_seconds: float) -> None:
    if ttl_seconds <= 0.0:
        return
    with _CACHE_LOCK:
        _CERT_CACHE[cache_key] = (time.monotonic() + ttl_seconds, dict(payload))


"""
Evaluates TLS certificate longevity, configuration anomalies, and optional CT logs for a candidate domain.
Input:
- candidate (str): Candidate domain or subdomain to inspect.
- root_domain (str): Reference root domain used for issuer comparison (default: "").
- online (bool): Whether live network TLS handshakes and CT lookups are permitted (default: True).
- port (int): Target TLS port for certificate retrieval (default: 443).
- timeout (float): Overall TLS connection timeout in seconds (default: 5.0).
- tcp_timeout (float | None): Optional explicit TCP connect timeout in seconds (default: None).
- tls_timeout (float | None): Optional explicit TLS handshake timeout in seconds (default: None).
- include_ct_logs (bool): Whether to query passive CT logs for the candidate (default: False).
- ct_timeout (float): Network timeout in seconds for CT log queries (default: 3.0).
- cache_ttl_seconds (float): In-memory cache TTL in seconds (default: DEFAULT_CACHE_TTL_SECONDS).
- allow_redirect_fallback (bool): Whether to follow HTTP-to-HTTPS redirect targets on TLS failure (default: True).
- root_cert_info (dict[str, Any] | None): Optional pre-fetched root domain certificate metadata (default: None).
- cached_cert (dict[str, Any] | None): Optional pre-fetched candidate certificate metadata (default: None).
- use_cache (bool): Whether to use the thread-safe in-memory certificate and CT caches (default: True).
- weight_base (float): Base scoring weight assigned to this control (default: DEFAULT_WEIGHT_BASE).
- crit_threshold (float): Score threshold at or above which the finding is marked critical (default: DEFAULT_CRIT_THRESHOLD).
Output:
- CheckResult: Normalized check result containing status, risk score, weight, critical flag, and diagnostic details.
"""
def run_cert_check(
    candidate: str,
    root_domain: str = "",
    *,
    online: bool = True,
    port: int = 443,
    timeout: float = 5.0,
    tcp_timeout: float | None = None,
    tls_timeout: float | None = None,
    include_ct_logs: bool = False,
    ct_timeout: float = 3.0,
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
    allow_redirect_fallback: bool = True,
    root_cert_info: dict[str, Any] | None = None,
    cached_cert: dict[str, Any] | None = None,
    use_cache: bool = True,
    weight_base: float = DEFAULT_WEIGHT_BASE,
    crit_threshold: float = DEFAULT_CRIT_THRESHOLD,
) -> CheckResult:
    target = _clean_host(candidate)
    clean_root = _clean_host(root_domain)

    if not target:
        return CheckResult(
            control=CONTROL_NAME,
            status="skipped",
            score=None,
            weight=0.0,
            weight_base=weight_base,
            critical=False,
            crit_threshold=crit_threshold,
            details={
                "candidate": candidate,
                "root_domain": clean_root,
                "reason": "empty_or_invalid_candidate",
            },
        )

    cache_key = f"{target}:{int(port)}"
    cert_info: dict[str, Any] | None = None
    source_type = "none"

    if isinstance(cached_cert, dict) and cached_cert:
        cert_info = dict(cached_cert)
        source_type = "provided_cache"
    elif use_cache:
        memo = _get_cached_cert(cache_key, cache_ttl_seconds)
        if memo is not None:
            cert_info = memo
            source_type = "memory_cache"

    if cert_info is None and not online:
        return CheckResult(
            control=CONTROL_NAME,
            status="skipped",
            score=None,
            weight=0.0,
            weight_base=weight_base,
            critical=False,
            crit_threshold=crit_threshold,
            details={
                "candidate": target,
                "root_domain": clean_root,
                "port": int(port),
                "reason": "offline_mode_no_cached_certificate",
            },
        )

    if cert_info is None:
        try:
            cert_info = fetch_tls_certificate(
                target,
                port=port,
                timeout=timeout,
                tcp_timeout=tcp_timeout,
                tls_timeout=tls_timeout,
                allow_redirect_fallback=allow_redirect_fallback,
            )
            source_type = "tls_live"
            if use_cache:
                _set_cached_cert(cache_key, cert_info, cache_ttl_seconds)
        except Exception as exc:  # noqa: BLE001
            return CheckResult(
                control=CONTROL_NAME,
                status="error",
                score=None,
                weight=0.0,
                weight_base=weight_base,
                critical=False,
                crit_threshold=crit_threshold,
                details={
                    "candidate": target,
                    "root_domain": clean_root,
                    "port": int(port),
                    "reason": _classify_tls_failure(exc),
                    "error": f"{type(exc).__name__}: {exc}",
                },
            )

    resolved_root_cert = root_cert_info
    if resolved_root_cert is None and online and clean_root and clean_root != target:
        root_key = f"{clean_root}:{int(port)}"
        cached_root = _get_cached_cert(root_key, cache_ttl_seconds) if use_cache else None
        if cached_root is not None:
            resolved_root_cert = cached_root
        else:
            try:
                resolved_root_cert = fetch_tls_certificate(
                    clean_root,
                    port=port,
                    timeout=timeout,
                    tcp_timeout=tcp_timeout,
                    tls_timeout=tls_timeout,
                    allow_redirect_fallback=allow_redirect_fallback,
                )
                if use_cache:
                    _set_cached_cert(root_key, resolved_root_cert, cache_ttl_seconds)
            except Exception:  # noqa: BLE001
                resolved_root_cert = None

    ct_summary: dict[str, Any] | None = None
    if online and include_ct_logs:
        ct_summary = lookup_ct_logs(
            target,
            timeout=ct_timeout,
            use_cache=use_cache,
            cache_ttl_seconds=cache_ttl_seconds,
        )

    has_cert_data = bool(
        cert_info.get("not_before") or cert_info.get("subject") or cert_info.get("san_dns")
    )
    if not has_cert_data:
        details: dict[str, Any] = {
            "candidate": target,
            "root_domain": clean_root,
            "port": int(port),
            "source": source_type,
            "reason": "empty_peer_certificate_fields",
            "certificate": cert_info,
        }
        if ct_summary is not None:
            details["ct_logs"] = ct_summary
        return CheckResult(
            control=CONTROL_NAME,
            status="degraded",
            score=0.0,
            weight=round(weight_base * 0.25, 4),
            weight_base=weight_base,
            critical=False,
            crit_threshold=crit_threshold,
            details=details,
        )

    risk_score, factors = _score_certificate_profile(
        cert_info,
        root_cert_info=resolved_root_cert,
    )
    effective_weight = round(weight_base, 4)
    is_critical = risk_score >= crit_threshold

    details = {
        "candidate": target,
        "root_domain": clean_root,
        "port": int(port),
        "source": source_type,
        "factors": factors,
        "certificate": cert_info,
        "root_issuer": (
            (resolved_root_cert.get("issuer_org") or resolved_root_cert.get("issuer_cn"))
            if isinstance(resolved_root_cert, dict)
            else None
        ),
    }
    if ct_summary is not None:
        details["ct_logs"] = ct_summary

    return CheckResult(
        control=CONTROL_NAME,
        status="ok",
        score=risk_score,
        weight=effective_weight,
        weight_base=weight_base,
        critical=is_critical,
        crit_threshold=crit_threshold,
        details=details,
    )


@dataclass
class CertCheckTask:
    """Callable TLS certificate check task wrapper for parallel worker execution."""

    online: bool = True
    port: int = 443
    timeout: float = 5.0
    tcp_timeout: float | None = None
    tls_timeout: float | None = None
    include_ct_logs: bool = False
    ct_timeout: float = 3.0
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS
    allow_redirect_fallback: bool = True
    root_cert_info: dict[str, Any] | None = None
    use_cache: bool = True
    weight_base: float = DEFAULT_WEIGHT_BASE
    crit_threshold: float = DEFAULT_CRIT_THRESHOLD
    cached_certs: dict[str, dict[str, Any]] = field(default_factory=dict)

    """
    Executes the TLS certificate check for a single 'runs' entry dictionary.
    Input:
    - entry (dict[str, Any]): Run entry dictionary containing candidate and target metadata.
    Output:
    - CheckResult: Normalized TLS certificate check result for the entry.
    """
    def __call__(self, entry: dict[str, Any]) -> CheckResult:
        candidate = str(entry.get("candidate") or "")
        root_domain = str(entry.get("root_domain") or entry.get("target") or "")
        entry_online = (
            self.online
            if "online" not in entry
            else bool(entry.get("online"))
        )
        cached = self.cached_certs.get(candidate)

        return run_cert_check(
            candidate=candidate,
            root_domain=root_domain,
            online=entry_online,
            port=self.port,
            timeout=self.timeout,
            tcp_timeout=self.tcp_timeout,
            tls_timeout=self.tls_timeout,
            include_ct_logs=self.include_ct_logs,
            ct_timeout=self.ct_timeout,
            cache_ttl_seconds=self.cache_ttl_seconds,
            allow_redirect_fallback=self.allow_redirect_fallback,
            root_cert_info=self.root_cert_info,
            cached_cert=cached,
            use_cache=self.use_cache,
            weight_base=self.weight_base,
            crit_threshold=self.crit_threshold,
        )