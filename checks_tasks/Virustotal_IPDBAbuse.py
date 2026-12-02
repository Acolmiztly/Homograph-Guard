"""Reputation and public network intelligence check (free public APIs + optional VT/AbuseIPDB)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass, field
import json
import math
import os
import socket
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from score_calculator import CheckResult

CONTROL_NAME = "Virustotal.IPDBAbuse"
DEFAULT_WEIGHT_BASE = 1.35
DEFAULT_CRIT_THRESHOLD = 0.70
DEFAULT_MAX_IPS = 3
DEFAULT_CACHE_TTL_SECONDS = 900.0

VT_DOMAIN_URL = "https://www.virustotal.com/api/v3/domains/{domain}"
VT_IP_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
RDAP_DOMAIN_URL = "https://rdap.org/domain/{domain}"
IP_API_URL = "http://ip-api.com/json/{ip}"

_CACHE_LOCK = threading.Lock()
# key -> (expires_at_monotonic, payload_dict)
_VT_DOMAIN_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_VT_IP_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_ABUSE_IP_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_RDAP_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_IP_GEO_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}

_DNS_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="ReputationDns")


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
Normalizes a domain or subdomain string to lowercase without wildcard prefixes or trailing dots.
Input:
- host (str): Raw domain or subdomain string to normalize.
Output:
- str: Cleaned and normalized domain or subdomain string.
"""
def _clean_host(host: str) -> str:
    cleaned = host.strip().lower().rstrip(".")
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    return cleaned


"""
Resolves an API key from an explicit parameter or falls back to an environment variable.
Input:
- explicit_key (str | None): Explicitly provided API key string, if any.
- env_var (str): Name of the environment variable to inspect when explicit_key is empty.
Output:
- str: Stripped API key string, or an empty string if unavailable.
"""
def _resolve_key(explicit_key: str | None, env_var: str) -> str:
    if isinstance(explicit_key, str) and explicit_key.strip():
        return explicit_key.strip()
    return (os.getenv(env_var) or "").strip()


"""
Retrieves a non-expired payload copy from a thread-safe TTL cache dictionary.
Input:
- cache (dict[str, tuple[float, dict[str, Any]]]): Target cache mapping keys to (expiration_timestamp, payload_dict).
- key (str): Cache lookup key.
- ttl_seconds (float): Configured cache time-to-live in seconds; values <= 0 disable cache reads.
Output:
- dict[str, Any] | None: Copy of the cached payload with 'cached=True' if valid, otherwise None.
"""
def _cache_get(
    cache: dict[str, tuple[float, dict[str, Any]]],
    key: str,
    ttl_seconds: float,
) -> dict[str, Any] | None:
    if ttl_seconds <= 0.0:
        return None
    now = time.monotonic()
    with _CACHE_LOCK:
        entry = cache.get(key)
        if entry is None:
            return None
        expires_at, payload = entry
        if now >= expires_at:
            cache.pop(key, None)
            return None
        return dict(payload, cached=True)


"""
Stores a copy of a payload dictionary in a thread-safe TTL cache with an expiration timestamp.
Input:
- cache (dict[str, tuple[float, dict[str, Any]]]): Target cache mapping keys to (expiration_timestamp, payload_dict).
- key (str): Cache storage key.
- payload (dict[str, Any]): Payload dictionary to cache.
- ttl_seconds (float): Time-to-live in seconds; values <= 0 disable cache writes.
"""
def _cache_set(
    cache: dict[str, tuple[float, dict[str, Any]]],
    key: str,
    payload: dict[str, Any],
    ttl_seconds: float,
) -> None:
    if ttl_seconds <= 0.0:
        return
    with _CACHE_LOCK:
        cache[key] = (time.monotonic() + ttl_seconds, dict(payload))


"""
Performs an HTTP GET request expecting a JSON object response and decodes it safely.
Input:
- url (str): Target endpoint URL to query.
- headers (dict[str, str] | None): Optional additional HTTP request headers (default: None).
- timeout (float): Network timeout in seconds for the HTTP request (default: 6.0).
Output:
- tuple[dict[str, Any] | None, int | None, str | None]: Tuple containing (parsed JSON dict or None, HTTP status code or None, error tag or None).
"""
def _fetch_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 6.0,
) -> tuple[dict[str, Any] | None, int | None, str | None]:
    req_headers = {"Accept": "application/json", "User-Agent": "Mozilla/5.0"}
    if headers:
        req_headers.update(headers)
    req = Request(url, headers=req_headers, method="GET")
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return parsed, int(getattr(resp, "status", 200) or 200), None
        return None, int(getattr(resp, "status", 200) or 200), "unexpected_json_shape"
    except HTTPError as exc:
        err_tag = "rate_limited_429" if exc.code == 429 else f"http_{exc.code}"
        return None, int(exc.code), err_tag
    except (URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        return None, None, f"{type(exc).__name__}: {exc}"


"""
Thread-safely resolves unique IPv4 and IPv6 addresses for a candidate hostname within a bounded timeout.
Input:
- candidate (str): Candidate domain or subdomain to resolve.
- timeout (float): Maximum DNS resolution timeout in seconds (default: 3.0).
- max_ips (int): Maximum number of unique IP addresses to return (default: DEFAULT_MAX_IPS).
Output:
- list[str]: List of resolved unique IP address strings, or an empty list on failure or timeout.
"""
def resolve_candidate_ips(
    candidate: str,
    *,
    timeout: float = 3.0,
    max_ips: int = DEFAULT_MAX_IPS,
) -> list[str]:
    host = _clean_host(candidate)
    if not host:
        return []

    bounded_max = max(1, int(max_ips))

    def _lookup() -> list[str]:
        found: list[str] = []
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        for info in infos:
            sockaddr = info[4]
            if sockaddr:
                ip_str = str(sockaddr[0]).split("%", 1)[0]
                if ip_str and ip_str not in found:
                    found.append(ip_str)
                    if len(found) >= bounded_max:
                        break
        return found

    try:
        fut = _DNS_POOL.submit(_lookup)
        return fut.result(timeout=max(0.25, float(timeout)))
    except (FuturesTimeoutError, socket.gaierror, OSError, Exception):  # noqa: BLE001
        return []


"""
Queries the free public RDAP endpoint (no API key required) for domain registration and status metadata.
Input:
- domain (str): Target domain name to query via RDAP.
- timeout (float): HTTP request timeout in seconds (default: 5.0).
- use_cache (bool): Whether to read from and write to the in-memory RDAP TTL cache (default: True).
- cache_ttl_seconds (float): Cache entry time-to-live in seconds (default: DEFAULT_CACHE_TTL_SECONDS).
Output:
- dict[str, Any]: Dictionary containing RDAP lookup status, registration metadata, domain statuses, and risk score.
"""
def query_public_rdap_domain(
    domain: str,
    *,
    timeout: float = 5.0,
    use_cache: bool = True,
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
) -> dict[str, Any]:
    target = _clean_host(domain)
    if not target:
        return {"ok": False, "error": "invalid_domain", "score": 0.0}

    if use_cache:
        cached = _cache_get(_RDAP_CACHE, target, cache_ttl_seconds)
        if cached is not None:
            return cached

    url = RDAP_DOMAIN_URL.format(domain=quote(target))
    payload, status_code, err = _fetch_json(url, timeout=timeout)

    if status_code == 404:
        result = {
            "ok": True,
            "domain": target,
            "registered": False,
            "status": ["unregistered_or_not_found"],
            "score": 0.0,
            "cached": False,
        }
    elif payload is None:
        return {
            "ok": False,
            "domain": target,
            "status_code": status_code,
            "error": err or "rdap_request_failed",
            "score": 0.0,
        }
    else:
        statuses = payload.get("status") if isinstance(payload.get("status"), list) else []
        events = payload.get("events") if isinstance(payload.get("events"), list) else []
        reg_event = next(
            (
                ev.get("eventDate")
                for ev in events
                if isinstance(ev, dict) and ev.get("eventAction") == "registration"
            ),
            None,
        )
        status_lower = {str(s).lower() for s in statuses}
        rdap_score = 0.25 if any("hold" in s for s in status_lower) else 0.0
        result = {
            "ok": True,
            "domain": target,
            "registered": True,
            "registration_date": reg_event,
            "status": [str(s) for s in statuses],
            "score": round(rdap_score, 4),
            "cached": False,
        }

    if use_cache:
        _cache_set(_RDAP_CACHE, target, result, cache_ttl_seconds)

    return result


"""
Queries the free public ip-api.com endpoint (no API key required) for IP geolocation and ASN context.
Input:
- ip_address (str): IPv4 or IPv6 address string to look up.
- timeout (float): HTTP request timeout in seconds (default: 4.0).
- use_cache (bool): Whether to read from and write to the in-memory IP geolocation TTL cache (default: True).
- cache_ttl_seconds (float): Cache entry time-to-live in seconds (default: DEFAULT_CACHE_TTL_SECONDS).
Output:
- dict[str, Any]: Dictionary containing geolocation, ISP, organization, ASN details, and baseline score.
"""
def query_public_ip_api(
    ip_address: str,
    *,
    timeout: float = 4.0,
    use_cache: bool = True,
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
) -> dict[str, Any]:
    ip_clean = ip_address.strip()
    if not ip_clean:
        return {"ok": False, "error": "empty_ip", "score": 0.0}

    if use_cache:
        cached = _cache_get(_IP_GEO_CACHE, ip_clean, cache_ttl_seconds)
        if cached is not None:
            return cached

    url = IP_API_URL.format(ip=quote(ip_clean))
    payload, _, err = _fetch_json(url, timeout=timeout)
    if payload is None or str(payload.get("status") or "").lower() != "success":
        return {
            "ok": False,
            "ip": ip_clean,
            "error": err
            or str(payload.get("message") if isinstance(payload, dict) else "ip_api_failed"),
            "score": 0.0,
        }

    result = {
        "ok": True,
        "ip": ip_clean,
        "country": payload.get("country"),
        "country_code": payload.get("countryCode"),
        "region": payload.get("regionName"),
        "city": payload.get("city"),
        "isp": payload.get("isp"),
        "org": payload.get("org"),
        "as_info": payload.get("as"),
        "score": 0.0,
        "cached": False,
    }

    if use_cache:
        _cache_set(_IP_GEO_CACHE, ip_clean, result, cache_ttl_seconds)

    return result


"""
Extracts engine verdict counts and computes a normalized risk score from a VirusTotal v3 API payload.
Input:
- payload (dict[str, Any]): Decoded JSON response dictionary returned by VirusTotal v3 API.
Output:
- dict[str, Any]: Dictionary containing malicious/suspicious/harmless/undetected counts, reputation, and normalized score.
"""
def _parse_vt_stats(payload: dict[str, Any]) -> dict[str, Any]:
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    attrs = data.get("attributes") if isinstance(data.get("attributes"), dict) else {}
    stats = (
        attrs.get("last_analysis_stats")
        if isinstance(attrs.get("last_analysis_stats"), dict)
        else {}
    )

    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    harmless = int(stats.get("harmless") or 0)
    undetected = int(stats.get("undetected") or 0)
    total_engines = malicious + suspicious + harmless + undetected

    if malicious > 0 or suspicious > 0:
        weighted_hits = malicious + (0.5 * suspicious)
        ratio = weighted_hits / max(total_engines, 1)
        vt_score = _clamp01(
            max(ratio, min(1.0, (0.25 * malicious) + (0.12 * suspicious)))
        )
    else:
        vt_score = 0.0

    return {
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "total_engines": total_engines,
        "reputation": attrs.get("reputation"),
        "score": round(vt_score, 4),
    }


"""
Queries the VirusTotal v3 domain report endpoint with thread-safe TTL caching.
Input:
- domain (str): Target domain name to inspect on VirusTotal.
- api_key (str | None): Optional VirusTotal API key overriding the VT_API_KEY environment variable (default: None).
- timeout (float): HTTP request timeout in seconds (default: 8.0).
- use_cache (bool): Whether to read from and write to the in-memory VirusTotal domain cache (default: True).
- cache_ttl_seconds (float): Cache entry time-to-live in seconds (default: DEFAULT_CACHE_TTL_SECONDS).
Output:
- dict[str, Any]: Dictionary containing VirusTotal domain verdict statistics and normalized risk score.
"""
def query_virustotal_domain(
    domain: str,
    *,
    api_key: str | None = None,
    timeout: float = 8.0,
    use_cache: bool = True,
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
) -> dict[str, Any]:
    target = _clean_host(domain)
    if not target:
        return {"ok": False, "error": "invalid_domain", "score": 0.0}

    if use_cache:
        cached = _cache_get(_VT_DOMAIN_CACHE, target, cache_ttl_seconds)
        if cached is not None:
            return cached

    key = _resolve_key(api_key, "VT_API_KEY")
    if not key:
        return {"ok": False, "error": "missing_vt_api_key", "score": 0.0}

    url = VT_DOMAIN_URL.format(domain=quote(target))
    payload, status_code, err = _fetch_json(
        url,
        headers={"x-apikey": key, "Accept": "application/json"},
        timeout=timeout,
    )
    if payload is None:
        return {
            "ok": False,
            "domain": target,
            "status_code": status_code,
            "error": err or "vt_request_failed",
            "score": 0.0,
        }

    parsed = _parse_vt_stats(payload)
    result = {"ok": True, "domain": target, "cached": False, **parsed}

    if use_cache:
        _cache_set(_VT_DOMAIN_CACHE, target, result, cache_ttl_seconds)

    return result


"""
Queries the VirusTotal v3 IP address report endpoint with thread-safe TTL caching.
Input:
- ip_address (str): Target IPv4 or IPv6 address to inspect on VirusTotal.
- api_key (str | None): Optional VirusTotal API key overriding the VT_API_KEY environment variable (default: None).
- timeout (float): HTTP request timeout in seconds (default: 8.0).
- use_cache (bool): Whether to read from and write to the in-memory VirusTotal IP cache (default: True).
- cache_ttl_seconds (float): Cache entry time-to-live in seconds (default: DEFAULT_CACHE_TTL_SECONDS).
Output:
- dict[str, Any]: Dictionary containing VirusTotal IP verdict statistics and normalized risk score.
"""
def query_virustotal_ip(
    ip_address: str,
    *,
    api_key: str | None = None,
    timeout: float = 8.0,
    use_cache: bool = True,
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
) -> dict[str, Any]:
    ip_clean = ip_address.strip()
    if not ip_clean:
        return {"ok": False, "error": "empty_ip", "score": 0.0}

    if use_cache:
        cached = _cache_get(_VT_IP_CACHE, ip_clean, cache_ttl_seconds)
        if cached is not None:
            return cached

    key = _resolve_key(api_key, "VT_API_KEY")
    if not key:
        return {"ok": False, "error": "missing_vt_api_key", "score": 0.0}

    url = VT_IP_URL.format(ip=quote(ip_clean))
    payload, status_code, err = _fetch_json(
        url,
        headers={"x-apikey": key, "Accept": "application/json"},
        timeout=timeout,
    )
    if payload is None:
        return {
            "ok": False,
            "ip": ip_clean,
            "status_code": status_code,
            "error": err or "vt_ip_request_failed",
            "score": 0.0,
        }

    parsed = _parse_vt_stats(payload)
    result = {"ok": True, "ip": ip_clean, "cached": False, **parsed}

    if use_cache:
        _cache_set(_VT_IP_CACHE, ip_clean, result, cache_ttl_seconds)

    return result


"""
Queries the AbuseIPDB v2 check endpoint for a single IP address with thread-safe TTL caching.
Input:
- ip_address (str): Target IPv4 or IPv6 address to check on AbuseIPDB.
- api_key (str | None): Optional AbuseIPDB API key overriding the ABUSEIPDB_API_KEY environment variable (default: None).
- max_age_days (int): Maximum age in days of abuse reports to consider (default: 90).
- timeout (float): HTTP request timeout in seconds (default: 8.0).
- use_cache (bool): Whether to read from and write to the in-memory AbuseIPDB TTL cache (default: True).
- cache_ttl_seconds (float): Cache entry time-to-live in seconds (default: DEFAULT_CACHE_TTL_SECONDS).
Output:
- dict[str, Any]: Dictionary containing abuse confidence score, report count, network metadata, and normalized risk score.
"""
def query_abuseipdb_ip(
    ip_address: str,
    *,
    api_key: str | None = None,
    max_age_days: int = 90,
    timeout: float = 8.0,
    use_cache: bool = True,
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
) -> dict[str, Any]:
    ip_clean = ip_address.strip()
    if not ip_clean:
        return {"ok": False, "error": "empty_ip", "score": 0.0}

    cache_key = f"{ip_clean}:{int(max_age_days)}"
    if use_cache:
        cached = _cache_get(_ABUSE_IP_CACHE, cache_key, cache_ttl_seconds)
        if cached is not None:
            return cached

    key = _resolve_key(api_key, "ABUSEIPDB_API_KEY")
    if not key:
        return {"ok": False, "error": "missing_abuseipdb_api_key", "score": 0.0}

    query = urlencode({"ipAddress": ip_clean, "maxAgeInDays": int(max_age_days)})
    url = f"{ABUSEIPDB_CHECK_URL}?{query}"
    payload, status_code, err = _fetch_json(
        url,
        headers={"Key": key, "Accept": "application/json"},
        timeout=timeout,
    )
    if payload is None:
        return {
            "ok": False,
            "ip": ip_clean,
            "status_code": status_code,
            "error": err or "abuseipdb_request_failed",
            "score": 0.0,
        }

    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    confidence = float(data.get("abuseConfidenceScore") or 0.0)
    total_reports = int(data.get("totalReports") or 0)
    ip_score = round(_clamp01(confidence / 100.0), 4)

    result = {
        "ok": True,
        "ip": ip_clean,
        "abuse_confidence_score": confidence,
        "total_reports": total_reports,
        "country_code": data.get("countryCode"),
        "isp": data.get("isp"),
        "usage_type": data.get("usageType"),
        "is_whitelisted": bool(data.get("isWhitelisted", False)),
        "score": ip_score,
        "cached": False,
    }

    if use_cache:
        _cache_set(_ABUSE_IP_CACHE, cache_key, result, cache_ttl_seconds)

    return result


"""
Evaluates domain and IP reputation using free public intelligence APIs (RDAP, ip-api) and optional VirusTotal/AbuseIPDB feeds.
Input:
- candidate (str): Candidate domain or subdomain to evaluate.
- root_domain (str): Reference root domain associated with the scan (default: "").
- online (bool): Whether live external API requests and DNS resolution are permitted (default: False).
- vt_api_key (str | None): Optional VirusTotal API key (default: None).
- abuseipdb_api_key (str | None): Optional AbuseIPDB API key (default: None).
- candidate_ips (list[str] | None): Optional pre-resolved list of IP addresses for the candidate (default: None).
- resolve_ips (bool): Whether to resolve candidate IPs via DNS when candidate_ips is empty (default: True).
- max_ips (int): Maximum number of candidate IPs to inspect (default: DEFAULT_MAX_IPS).
- abuse_max_age_days (int): Maximum report age in days for AbuseIPDB queries (default: 90).
- timeout (float): Network timeout in seconds for external API queries (default: 8.0).
- use_cache (bool): Whether to use thread-safe in-memory TTL caches (default: True).
- cache_ttl_seconds (float): Cache entry time-to-live in seconds (default: DEFAULT_CACHE_TTL_SECONDS).
- cached_vt (dict[str, Any] | None): Optional pre-fetched VirusTotal domain report dictionary (default: None).
- cached_abuse (list[dict[str, Any]] | None): Optional pre-fetched list of AbuseIPDB IP report dictionaries (default: None).
- weight_base (float): Base scoring weight assigned to this control (default: DEFAULT_WEIGHT_BASE).
- crit_threshold (float): Score threshold at or above which the finding is marked critical (default: DEFAULT_CRIT_THRESHOLD).
Output:
- CheckResult: Normalized check result containing status, aggregated reputation risk score, weight, critical flag, and provider details.
"""
def run_virustotal_ipdbabuse_check(
    candidate: str,
    root_domain: str = "",
    *,
    online: bool = False,
    vt_api_key: str | None = None,
    abuseipdb_api_key: str | None = None,
    candidate_ips: list[str] | None = None,
    resolve_ips: bool = True,
    max_ips: int = DEFAULT_MAX_IPS,
    abuse_max_age_days: int = 90,
    timeout: float = 8.0,
    use_cache: bool = True,
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
    cached_vt: dict[str, Any] | None = None,
    cached_abuse: list[dict[str, Any]] | None = None,
    weight_base: float = DEFAULT_WEIGHT_BASE,
    crit_threshold: float = DEFAULT_CRIT_THRESHOLD,
) -> CheckResult:
    target = _clean_host(candidate)
    clean_root = _clean_host(root_domain)
    bounded_max_ips = max(1, int(max_ips))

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
                "online": online,
                "reason": "empty_or_invalid_candidate",
            },
        )

    vt_report: dict[str, Any] | None = None
    abuse_reports: list[dict[str, Any]] = []
    rdap_report: dict[str, Any] | None = None
    ip_geo_reports: list[dict[str, Any]] = []

    ips_checked: list[str] = []
    seen_ips: set[str] = set()
    for raw_ip in candidate_ips or []:
        ip_s = str(raw_ip).strip()
        if ip_s and ip_s not in seen_ips:
            seen_ips.add(ip_s)
            ips_checked.append(ip_s)
            if len(ips_checked) >= bounded_max_ips:
                break

    if isinstance(cached_vt, dict) and cached_vt:
        vt_report = dict(cached_vt, cached=True)
    elif use_cache:
        vt_report = _cache_get(_VT_DOMAIN_CACHE, target, cache_ttl_seconds)

    if isinstance(cached_abuse, list) and cached_abuse:
        abuse_reports = [dict(r, cached=True) for r in cached_abuse if isinstance(r, dict)]
    elif use_cache and ips_checked:
        for ip_addr in ips_checked:
            memo_ip = _cache_get(
                _ABUSE_IP_CACHE,
                f"{ip_addr}:{int(abuse_max_age_days)}",
                cache_ttl_seconds,
            )
            if memo_ip is not None:
                abuse_reports.append(memo_ip)

    if not online and vt_report is None and not abuse_reports:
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
                "online": False,
                "reason": "offline_mode_no_cached_reputation_data",
            },
        )

    resolved_vt_key = _resolve_key(vt_api_key, "VT_API_KEY")
    resolved_abuse_key = _resolve_key(abuseipdb_api_key, "ABUSEIPDB_API_KEY")

    if online:
        if vt_report is None and resolved_vt_key:
            vt_report = query_virustotal_domain(
                target,
                api_key=resolved_vt_key,
                timeout=timeout,
                use_cache=use_cache,
                cache_ttl_seconds=cache_ttl_seconds,
            )

        if not ips_checked and resolve_ips:
            ips_checked = resolve_candidate_ips(
                target,
                timeout=min(timeout, 3.0),
                max_ips=bounded_max_ips,
            )

        if resolved_abuse_key:
            existing_abuse_ips = {str(r.get("ip")) for r in abuse_reports if r.get("ip")}
            for ip_addr in ips_checked[:bounded_max_ips]:
                if ip_addr in existing_abuse_ips:
                    continue
                rep = query_abuseipdb_ip(
                    ip_addr,
                    api_key=resolved_abuse_key,
                    max_age_days=abuse_max_age_days,
                    timeout=timeout,
                    use_cache=use_cache,
                    cache_ttl_seconds=cache_ttl_seconds,
                )
                abuse_reports.append(rep)

        rdap_report = query_public_rdap_domain(
            target,
            timeout=min(timeout, 4.0),
            use_cache=use_cache,
            cache_ttl_seconds=cache_ttl_seconds,
        )
        for ip_addr in ips_checked[:bounded_max_ips]:
            ip_geo_reports.append(
                query_public_ip_api(
                    ip_addr,
                    timeout=min(timeout, 3.5),
                    use_cache=use_cache,
                    cache_ttl_seconds=cache_ttl_seconds,
                )
            )

    signals: list[tuple[float, float, str]] = []
    factors: list[str] = []
    providers_used: list[str] = []

    if isinstance(vt_report, dict) and vt_report.get("ok"):
        vt_score = _clamp01(float(vt_report.get("score") or 0.0))
        signals.append((vt_score, 1.0, "virustotal_domain"))
        providers_used.append("virustotal_domain")
        malicious_cnt = int(vt_report.get("malicious") or 0)
        suspicious_cnt = int(vt_report.get("suspicious") or 0)
        if malicious_cnt > 0:
            factors.append(f"vt_malicious_{malicious_cnt}")
        if suspicious_cnt > 0:
            factors.append(f"vt_suspicious_{suspicious_cnt}")
        if malicious_cnt == 0 and suspicious_cnt == 0:
            factors.append("vt_clean_or_undetected")

    valid_abuse = [r for r in abuse_reports if r.get("ok") and not r.get("is_whitelisted")]
    if valid_abuse:
        max_abuse_score = max(
            _clamp01(float(r.get("score") or 0.0)) for r in valid_abuse
        )
        signals.append((max_abuse_score, 0.85, "abuseipdb_ip"))
        providers_used.append("abuseipdb_ip")
        peak_conf = max(
            float(r.get("abuse_confidence_score") or 0.0) for r in valid_abuse
        )
        if peak_conf >= 50.0:
            factors.append(f"abuseipdb_high_confidence_{peak_conf:.0f}")
        elif peak_conf > 0.0:
            factors.append(f"abuseipdb_reports_{peak_conf:.0f}")

    if isinstance(rdap_report, dict) and rdap_report.get("ok"):
        rdap_score = _clamp01(float(rdap_report.get("score") or 0.0))
        signals.append((rdap_score, 0.45, "public_rdap"))
        providers_used.append("public_rdap")
        if not rdap_report.get("registered"):
            factors.append("rdap_not_registered")
        elif rdap_score > 0.0:
            factors.append("rdap_hold_status")

    valid_geo = [g for g in ip_geo_reports if g.get("ok")]
    if valid_geo:
        signals.append((0.0, 0.35, "public_ip_api"))
        providers_used.append("public_ip_api")
        factors.append("ip_asn_context_resolved")

    if not signals:
        return CheckResult(
            control=CONTROL_NAME,
            status="degraded",
            score=None,
            weight=0.0,
            weight_base=weight_base,
            critical=False,
            crit_threshold=crit_threshold,
            details={
                "candidate": target,
                "root_domain": clean_root,
                "online": online,
                "ips_checked": ips_checked,
                "virustotal": vt_report,
                "abuseipdb": abuse_reports,
                "public_rdap": rdap_report,
                "public_ip_api": ip_geo_reports,
                "reason": "no_active_reputation_provider_response",
            },
        )

    weighted_sum = sum(sc * w for sc, w, _ in signals)
    total_w = sum(w for _, w, _ in signals)
    combined_score = round(_clamp01(weighted_sum / total_w), 4)

    coverage_ratio = total_w / 1.85
    effective_weight = round(
        weight_base * max(0.35, min(1.0, coverage_ratio)),
        4,
    )
    is_critical = combined_score >= crit_threshold
    status = "ok" if online else "degraded"

    return CheckResult(
        control=CONTROL_NAME,
        status=status,
        score=combined_score,
        weight=effective_weight,
        weight_base=weight_base,
        critical=is_critical,
        crit_threshold=crit_threshold,
        details={
            "candidate": target,
            "root_domain": clean_root,
            "online": online,
            "ips_checked": ips_checked,
            "providers_used": providers_used,
            "factors": factors,
            "virustotal": vt_report,
            "abuseipdb": abuse_reports,
            "public_rdap": rdap_report,
            "public_ip_api": ip_geo_reports,
        },
    )


@dataclass
class VirusTotalAbuseIpDbTask:
    """Callable reputation check task for parallel worker threads."""

    online: bool = False
    vt_api_key: str | None = None
    abuseipdb_api_key: str | None = None
    resolve_ips: bool = True
    max_ips: int = DEFAULT_MAX_IPS
    abuse_max_age_days: int = 90
    timeout: float = 8.0
    use_cache: bool = True
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS
    weight_base: float = DEFAULT_WEIGHT_BASE
    crit_threshold: float = DEFAULT_CRIT_THRESHOLD
    cached_vt_by_domain: dict[str, dict[str, Any]] = field(default_factory=dict)
    cached_abuse_by_ip: dict[str, dict[str, Any]] = field(default_factory=dict)

    """
    Executes the reputation and public intelligence check for a single 'runs' entry dictionary.
    Input:
    - entry (dict[str, Any]): Run entry dictionary containing candidate, target, and optional IP or online flags.
    Output:
    - CheckResult: Normalized reputation check result for the entry.
    """
    def __call__(self, entry: dict[str, Any]) -> CheckResult:
        candidate = str(entry.get("candidate") or "")
        root_domain = str(entry.get("root_domain") or entry.get("target") or "")
        entry_online = (
            self.online
            if "online" not in entry
            else bool(entry.get("online"))
        )
        clean_cand = _clean_host(candidate)

        entry_ips_raw = entry.get("ips") or entry.get("candidate_ips") or []
        entry_ips = (
            [str(ip).strip() for ip in entry_ips_raw if str(ip).strip()]
            if isinstance(entry_ips_raw, (list, tuple, set))
            else []
        )

        cached_vt = self.cached_vt_by_domain.get(clean_cand) or self.cached_vt_by_domain.get(
            candidate
        )
        cached_abuse: list[dict[str, Any]] = []
        for ip_addr in entry_ips:
            if ip_addr in self.cached_abuse_by_ip:
                cached_abuse.append(self.cached_abuse_by_ip[ip_addr])

        return run_virustotal_ipdbabuse_check(
            candidate=candidate,
            root_domain=root_domain,
            online=entry_online,
            vt_api_key=self.vt_api_key,
            abuseipdb_api_key=self.abuseipdb_api_key,
            candidate_ips=entry_ips,
            resolve_ips=self.resolve_ips,
            max_ips=self.max_ips,
            abuse_max_age_days=self.abuse_max_age_days,
            timeout=self.timeout,
            use_cache=self.use_cache,
            cache_ttl_seconds=self.cache_ttl_seconds,
            cached_vt=cached_vt,
            cached_abuse=cached_abuse or None,
            weight_base=self.weight_base,
            crit_threshold=self.crit_threshold,
        )