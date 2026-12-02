"""RDAP domain registration check (with dedicated .com support) for candidate risk scoring."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import math
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from score_calculator import CheckResult

CONTROL_NAME = "WHOIS_RDAP"
DEFAULT_WEIGHT_BASE = 1.20
DEFAULT_CRIT_THRESHOLD = 0.85
DEFAULT_CACHE_TTL_SECONDS = 900.0

COM_RDAP_DOMAIN_URL = "https://rdap.verisign.com/com/v1/domain/{domain}"
IANA_DNS_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"

DEFAULT_HEADERS: dict[str, str] = {
    "Accept": "application/rdap+json, application/json;q=0.9, */*;q=0.1",
    "User-Agent": "Mozilla/5.0 (compatible; DomainRiskAnalyzer/1.0)",
}

_CACHE_LOCK = threading.Lock()
# reg_domain -> (expires_at_monotonic, {"rdap_url": ..., "parsed": ...})
_RDAP_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_IANA_BOOTSTRAP_CACHE: dict[str, str] | None = None
_IANA_BOOTSTRAP_EXPIRES_AT: float = 0.0


"""
Returns the current timezone-aware UTC datetime.
Output:
- datetime: Current UTC datetime object.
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
- str: Cleaned and normalized hostname or domain string.
"""
def _clean_host(host: str) -> str:
    cleaned = host.strip().lower().rstrip(".")
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    return cleaned


"""
Extracts the registrable domain (e.g., 'example.com') from a hostname or multi-level subdomain.
Input:
- host (str): Hostname, subdomain, or domain string to extract the registrable domain from.
Output:
- str: Extracted registrable domain string, or an empty string if invalid.
"""
def extract_registrable_domain(host: str) -> str:
    cleaned = _clean_host(host)
    if not cleaned:
        return ""
    labels = [lbl for lbl in cleaned.split(".") if lbl]
    if len(labels) <= 2:
        return cleaned
    return ".".join(labels[-2:])


"""
Parses an ISO-8601 or RDAP event timestamp string into a timezone-aware UTC datetime.
Input:
- raw_value (Any): Raw event timestamp value to parse.
Output:
- datetime | None: Parsed timezone-aware UTC datetime object, or None if invalid or unparseable.
"""
def _parse_rdap_date(raw_value: Any) -> datetime | None:
    if not isinstance(raw_value, str) or not raw_value.strip():
        return None
    text = raw_value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


"""
Fetches and decodes a JSON dictionary response from an HTTP or RDAP endpoint.
Input:
- url (str): Target HTTP or RDAP endpoint URL to query.
- timeout (float): Network timeout in seconds for the HTTP request (default: 10.0).
Output:
- tuple[dict[str, Any] | None, int | None, str | None]: Tuple containing (decoded JSON dictionary or None, HTTP status code or None, error tag or None).
"""
def _fetch_json(
    url: str,
    *,
    timeout: float = 10.0,
) -> tuple[dict[str, Any] | None, int | None, str | None]:
    req = Request(url, headers=DEFAULT_HEADERS)
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return parsed, int(getattr(resp, "status", 200) or 200), None
        return None, int(getattr(resp, "status", 200) or 200), "unexpected_json_shape"
    except HTTPError as exc:
        err_tag = "not_found_404" if exc.code == 404 else (
            "rate_limited_429" if exc.code == 429 else f"http_{exc.code}"
        )
        return None, int(exc.code), err_tag
    except (URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        return None, None, f"{type(exc).__name__}: {exc}"


"""
Loads and caches the IANA RDAP DNS bootstrap TLD-to-base-URL mapping with TTL expiration.
Input:
- timeout (float): Network timeout in seconds when fetching the IANA bootstrap registry (default: 10.0).
- ttl_seconds (float): Cache entry time-to-live in seconds (default: DEFAULT_CACHE_TTL_SECONDS).
Output:
- dict[str, str]: Dictionary mapping lowercase TLDs to their authoritative RDAP base URLs.
"""
def _get_iana_tld_map(
    *,
    timeout: float = 10.0,
    ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
) -> dict[str, str]:
    global _IANA_BOOTSTRAP_CACHE, _IANA_BOOTSTRAP_EXPIRES_AT
    now = time.monotonic()
    with _CACHE_LOCK:
        if _IANA_BOOTSTRAP_CACHE is not None and now < _IANA_BOOTSTRAP_EXPIRES_AT:
            return dict(_IANA_BOOTSTRAP_CACHE)

    payload, _, _ = _fetch_json(IANA_DNS_BOOTSTRAP_URL, timeout=timeout)
    mapping: dict[str, str] = {}
    if isinstance(payload, dict):
        services = payload.get("services")
        if isinstance(services, list):
            for entry in services:
                if not isinstance(entry, list) or len(entry) < 2:
                    continue
                tlds, urls = entry[0], entry[1]
                if not isinstance(tlds, list) or not isinstance(urls, list) or not urls:
                    continue
                base_url = str(urls[0]).rstrip("/")
                for tld in tlds:
                    tld_clean = str(tld).strip().lower().lstrip(".")
                    if tld_clean and base_url:
                        mapping[tld_clean] = base_url

    with _CACHE_LOCK:
        if mapping:
            _IANA_BOOTSTRAP_CACHE = mapping
            _IANA_BOOTSTRAP_EXPIRES_AT = time.monotonic() + max(60.0, float(ttl_seconds))
        return dict(_IANA_BOOTSTRAP_CACHE or mapping)


"""
Resolves the authoritative RDAP domain lookup URL for a domain, prioritizing Verisign RDAP for '.com'.
Input:
- domain (str): Domain or subdomain name to resolve an RDAP lookup URL for.
- timeout (float): Network timeout in seconds if IANA bootstrap retrieval is needed (default: 10.0).
Output:
- str | None: Full RDAP domain query URL, or None if no RDAP endpoint is found for the TLD.
"""
def resolve_rdap_domain_url(domain: str, *, timeout: float = 10.0) -> str | None:
    reg_domain = extract_registrable_domain(domain)
    if not reg_domain or "." not in reg_domain:
        return None

    tld = reg_domain.rsplit(".", 1)[1].lower()
    encoded_domain = quote(reg_domain)

    if tld == "com":
        return COM_RDAP_DOMAIN_URL.format(domain=encoded_domain)

    tld_map = _get_iana_tld_map(timeout=timeout)
    base_url = tld_map.get(tld)
    if not base_url:
        return None
    return f"{base_url}/domain/{encoded_domain}"


"""
Extracts normalized registration metadata, dates, age metrics, EPP statuses, and nameservers from a raw RDAP response.
Input:
- payload (dict[str, Any]): Raw decoded JSON dictionary returned by an RDAP server.
- queried_domain (str): Normalized registrable domain name that was queried.
Output:
- dict[str, Any]: Normalized RDAP registration metadata dictionary.
"""
def parse_rdap_payload(payload: dict[str, Any], queried_domain: str) -> dict[str, Any]:
    events = payload.get("events")
    created_dt: datetime | None = None
    updated_dt: datetime | None = None
    expires_dt: datetime | None = None

    if isinstance(events, list):
        for ev in events:
            if not isinstance(ev, dict):
                continue
            action = str(ev.get("eventAction") or "").strip().lower()
            dt = _parse_rdap_date(ev.get("eventDate"))
            if dt is None:
                continue
            if action in {"registration", "created"} and created_dt is None:
                created_dt = dt
            elif action in {"last changed", "last update of rdap database", "updated"}:
                if updated_dt is None or dt > updated_dt:
                    updated_dt = dt
            elif action in {"expiration", "expires"}:
                expires_dt = dt

    now = _utc_now()
    age_days: int | None = None
    if created_dt is not None:
        age_days = max(0, int((now - created_dt).total_seconds() // 86400))

    days_until_expiration: int | None = None
    if expires_dt is not None:
        days_until_expiration = int((expires_dt - now).total_seconds() // 86400)

    statuses_raw = payload.get("status")
    statuses = (
        sorted(
            {
                str(s).strip().lower()
                for s in statuses_raw
                if isinstance(s, str) and s.strip()
            }
        )
        if isinstance(statuses_raw, list)
        else []
    )

    nameservers: list[str] = []
    ns_raw = payload.get("nameservers")
    if isinstance(ns_raw, list):
        for ns in ns_raw:
            if isinstance(ns, dict) and ns.get("ldhName"):
                ns_name = _clean_host(str(ns["ldhName"]))
                if ns_name and ns_name not in nameservers:
                    nameservers.append(ns_name)

    registrar_name: str | None = None
    entities = payload.get("entities")
    if isinstance(entities, list):
        for ent in entities:
            if not isinstance(ent, dict):
                continue
            roles = [str(r).lower() for r in (ent.get("roles") or [])]
            if "registrar" in roles:
                vcard = ent.get("vcardArray")
                if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                    for prop in vcard[1]:
                        if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                            registrar_name = str(prop[3]).strip() or None
                            break
                if not registrar_name and ent.get("handle"):
                    registrar_name = str(ent["handle"]).strip()
                break

    return {
        "domain": queried_domain,
        "handle": payload.get("handle"),
        "registrar": registrar_name,
        "created_at": created_dt.isoformat() if created_dt else None,
        "updated_at": updated_dt.isoformat() if updated_dt else None,
        "expires_at": expires_dt.isoformat() if expires_dt else None,
        "age_days": age_days,
        "days_until_expiration": days_until_expiration,
        "statuses": statuses,
        "nameservers": nameservers,
    }


"""
Computes a domain registration risk score in [0.0, 1.0] and returns triggered risk factors.
Input:
- parsed (dict[str, Any]): Normalized RDAP metadata dictionary returned by parse_rdap_payload().
- root_age_days (int | None): Optional registration age in days of the reference root domain (default: None).
Output:
- tuple[float, list[str]]: Tuple containing (clamped registration risk score, list of triggered factor strings).
"""
def _score_registration_risk(
    parsed: dict[str, Any],
    *,
    root_age_days: int | None = None,
) -> tuple[float, list[str]]:
    factors: list[str] = []
    score = 0.0

    age_days = parsed.get("age_days")
    if isinstance(age_days, int):
        if age_days <= 30:
            score += 0.65
            factors.append(f"very_recent_registration_{age_days}d")
        elif age_days <= 90:
            score += 0.45
            factors.append(f"recent_registration_{age_days}d")
        elif age_days <= 365:
            score += 0.20
            factors.append(f"young_domain_{age_days}d")
        else:
            factors.append(f"established_domain_{age_days}d")

        if (
            isinstance(root_age_days, int)
            and root_age_days > 365
            and age_days < (root_age_days * 0.25)
        ):
            score += 0.15
            factors.append("much_younger_than_root")

    statuses = set(parsed.get("statuses") or [])
    if not statuses or any(
        s in {"clienthold", "serverhold", "pendingdelete", "redemptionperiod"}
        for s in statuses
    ):
        score += 0.15
        factors.append("unusual_or_hold_epp_status")

    days_left = parsed.get("days_until_expiration")
    if isinstance(days_left, int) and 0 <= days_left <= 30:
        score += 0.10
        factors.append(f"expiring_soon_{days_left}d")

    return round(_clamp01(score), 4), factors


"""
Retrieves a non-expired RDAP cache entry for a registrable domain from the thread-safe memory cache.
Input:
- reg_domain (str): Normalized registrable domain name used as cache key.
- ttl_seconds (float): Configured cache time-to-live in seconds; values <= 0 disable cache reads.
Output:
- dict[str, Any] | None: Copy of the cached RDAP entry dictionary if valid, otherwise None.
"""
def _get_cached_rdap(
    reg_domain: str,
    ttl_seconds: float,
) -> dict[str, Any] | None:
    if ttl_seconds <= 0.0:
        return None
    now = time.monotonic()
    with _CACHE_LOCK:
        entry = _RDAP_CACHE.get(reg_domain)
        if entry is None:
            return None
        expires_at, payload = entry
        if now >= expires_at:
            _RDAP_CACHE.pop(reg_domain, None)
            return None
        return dict(payload)


"""
Stores a copy of an RDAP lookup result in the thread-safe in-memory cache with TTL expiration.
Input:
- reg_domain (str): Normalized registrable domain name used as cache key.
- payload (dict[str, Any]): Dictionary containing 'rdap_url' and 'parsed' RDAP metadata.
- ttl_seconds (float): Time-to-live in seconds; values <= 0 disable cache writes.
"""
def _set_cached_rdap(
    reg_domain: str,
    payload: dict[str, Any],
    ttl_seconds: float,
) -> None:
    if ttl_seconds <= 0.0:
        return
    with _CACHE_LOCK:
        _RDAP_CACHE[reg_domain] = (time.monotonic() + ttl_seconds, dict(payload))


"""
Executes an RDAP domain registration check (with dedicated .com support) on a candidate domain.
Input:
- candidate (str): Candidate domain or subdomain to evaluate.
- root_domain (str): Reference root domain associated with the scan (default: "").
- online (bool): Whether live HTTP RDAP lookups are allowed when cached data is unavailable (default: True).
- timeout (float): Network timeout in seconds for RDAP HTTP requests (default: 10.0).
- root_age_days (int | None): Optional registration age in days of the root domain (default: None).
- cached_record (dict[str, Any] | None): Optional pre-fetched parsed RDAP metadata dictionary (default: None).
- use_cache (bool): Whether to read from and write to the thread-safe in-memory RDAP cache (default: True).
- cache_ttl_seconds (float): Cache entry time-to-live in seconds (default: DEFAULT_CACHE_TTL_SECONDS).
- weight_base (float): Base scoring weight assigned to this control (default: DEFAULT_WEIGHT_BASE).
- crit_threshold (float): Score threshold at or above which the finding is marked critical (default: DEFAULT_CRIT_THRESHOLD).
Output:
- CheckResult: Normalized check result containing status, registration risk score, weight, critical flag, and RDAP details.
"""
def run_whois_rdap_check(
    candidate: str,
    root_domain: str = "",
    *,
    online: bool = True,
    timeout: float = 10.0,
    root_age_days: int | None = None,
    cached_record: dict[str, Any] | None = None,
    use_cache: bool = True,
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
    weight_base: float = DEFAULT_WEIGHT_BASE,
    crit_threshold: float = DEFAULT_CRIT_THRESHOLD,
) -> CheckResult:
    reg_candidate = extract_registrable_domain(candidate)
    reg_root = extract_registrable_domain(root_domain) if root_domain else ""
    is_com = reg_candidate.endswith(".com")

    if not reg_candidate:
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
                "root_domain": root_domain,
                "reason": "invalid_or_empty_domain",
            },
        )

    memo_entry = _get_cached_rdap(reg_candidate, cache_ttl_seconds) if use_cache else None

    parsed_data: dict[str, Any] | None = None
    source_type = "none"
    rdap_url = resolve_rdap_domain_url(reg_candidate, timeout=timeout)

    if isinstance(cached_record, dict) and cached_record:
        parsed_data = dict(cached_record)
        source_type = "provided_cache"
    elif memo_entry is not None and isinstance(memo_entry.get("parsed"), dict):
        parsed_data = dict(memo_entry["parsed"])
        rdap_url = memo_entry.get("rdap_url") or rdap_url
        source_type = "memory_cache"
    elif not online:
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
                "registrable_domain": reg_candidate,
                "root_domain": root_domain,
                "registrable_root": reg_root,
                "is_com": is_com,
                "rdap_url": rdap_url,
                "reason": "offline_mode_no_cached_rdap_data",
            },
        )
    else:
        if not rdap_url:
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
                    "registrable_domain": reg_candidate,
                    "root_domain": root_domain,
                    "is_com": is_com,
                    "reason": "no_rdap_endpoint_for_tld",
                },
            )

        raw_payload, status_code, err = _fetch_json(rdap_url, timeout=timeout)
        if status_code == 404:
            return CheckResult(
                control=CONTROL_NAME,
                status="degraded",
                score=0.0,
                weight=round(weight_base * 0.25, 4),
                weight_base=weight_base,
                critical=False,
                crit_threshold=crit_threshold,
                details={
                    "candidate": candidate,
                    "registrable_domain": reg_candidate,
                    "root_domain": root_domain,
                    "is_com": is_com,
                    "rdap_url": rdap_url,
                    "reason": "domain_not_found_in_rdap",
                },
            )

        if not raw_payload:
            return CheckResult(
                control=CONTROL_NAME,
                status="error",
                score=None,
                weight=0.0,
                weight_base=weight_base,
                critical=False,
                crit_threshold=crit_threshold,
                details={
                    "candidate": candidate,
                    "registrable_domain": reg_candidate,
                    "root_domain": root_domain,
                    "is_com": is_com,
                    "rdap_url": rdap_url,
                    "status_code": status_code,
                    "error": err or "rdap_lookup_failed",
                },
            )

        parsed_data = parse_rdap_payload(raw_payload, reg_candidate)
        source_type = "rdap_live"
        if use_cache:
            _set_cached_rdap(
                reg_candidate,
                {"rdap_url": rdap_url, "parsed": dict(parsed_data)},
                cache_ttl_seconds,
            )

    risk_score, factors = _score_registration_risk(
        parsed_data,
        root_age_days=root_age_days,
    )

    has_age = isinstance(parsed_data.get("age_days"), int)
    if has_age:
        status = "ok"
        effective_weight = round(weight_base * (1.05 if is_com else 1.0), 4)
    else:
        status = "degraded"
        effective_weight = round(weight_base * 0.5, 4)

    is_critical = risk_score >= crit_threshold
    return CheckResult(
        control=CONTROL_NAME,
        status=status,
        score=risk_score,
        weight=effective_weight,
        weight_base=weight_base,
        critical=is_critical,
        crit_threshold=crit_threshold,
        details={
            "candidate": candidate,
            "registrable_domain": reg_candidate,
            "root_domain": root_domain,
            "registrable_root": reg_root,
            "is_com": is_com,
            "rdap_url": rdap_url,
            "source": source_type,
            "factors": factors,
            "rdap": parsed_data,
        },
    )


@dataclass
class WhoisRdapCheckTask:
    """Callable RDAP registration check task for parallel worker threads."""

    online: bool = True
    timeout: float = 10.0
    root_age_days: int | None = None
    use_cache: bool = True
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS
    weight_base: float = DEFAULT_WEIGHT_BASE
    crit_threshold: float = DEFAULT_CRIT_THRESHOLD
    cached_records: dict[str, dict[str, Any]] = field(default_factory=dict)

    """
    Executes the RDAP registration check for a single 'runs' entry dictionary.
    Input:
    - entry (dict[str, Any]): Run entry dictionary containing candidate, target, and optional online execution flags.
    Output:
    - CheckResult: Normalized RDAP check result for the entry.
    """
    def __call__(self, entry: dict[str, Any]) -> CheckResult:
        candidate = str(entry.get("candidate") or "")
        root_domain = str(entry.get("root_domain") or entry.get("target") or "")
        entry_online = (
            self.online
            if "online" not in entry
            else bool(entry.get("online"))
        )
        reg_cand = extract_registrable_domain(candidate)
        cached = self.cached_records.get(reg_cand) or self.cached_records.get(candidate)

        return run_whois_rdap_check(
            candidate=candidate,
            root_domain=root_domain,
            online=entry_online,
            timeout=self.timeout,
            root_age_days=self.root_age_days,
            cached_record=cached,
            use_cache=self.use_cache,
            cache_ttl_seconds=self.cache_ttl_seconds,
            weight_base=self.weight_base,
            crit_threshold=self.crit_threshold,
        )