"""DNS records check (A, AAAA, MX, NS, TXT, CNAME, plus optional DMARC/DMAC) for risk scoring."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass, field
import math
import socket
import threading
import time
from typing import Any

from score_calculator import CheckResult

CONTROL_NAME = "DNS_check"
DEFAULT_WEIGHT_BASE = 1.15
DEFAULT_CRIT_THRESHOLD = 0.85
DEFAULT_CACHE_TTL_SECONDS = 900.0
DEFAULT_RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")

try:  # Optional dependency: dnspython provides rich RRset inspection.
    import dns.exception  # type: ignore[import-not-found]
    import dns.resolver  # type: ignore[import-not-found]

    _HAS_DNSPYTHON = True
except ImportError:  # pragma: no cover - fallback when dnspython is unavailable
    dns = None  # type: ignore[assignment]
    _HAS_DNSPYTHON = False

_CACHE_LOCK = threading.Lock()
# cache_key -> (expires_at_monotonic, snapshot_dict)
_DNS_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}

_INFLIGHT_META_LOCK = threading.Lock()
_INFLIGHT_LOCKS: dict[str, threading.Lock] = {}

_DNS_FALLBACK_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="DnsFallback")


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
- str: Cleaned and normalized domain string.
"""
def _clean_host(host: str) -> str:
    cleaned = host.strip().lower().rstrip(".")
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    return cleaned


"""
Extracts a best-effort registrable domain from a hostname or dotted variant.
Input:
- host (str): Domain or subdomain string to extract the registrable domain from.
Output:
- str: Best-effort registrable domain string, or an empty string if invalid.
"""
def _extract_registrable_domain(host: str) -> str:
    cleaned = _clean_host(host)
    if not cleaned:
        return ""
    labels = [lbl for lbl in cleaned.split(".") if lbl]
    if len(labels) <= 2:
        return cleaned
    return ".".join(labels[-2:])


"""
Creates a configured dnspython Resolver instance when dnspython is available.
Input:
- timeout (float): Overall query lifetime timeout in seconds (default: 4.0).
- nameservers (list[str] | None): Optional list of custom DNS nameserver IP addresses (default: None).
Output:
- Any: Configured dns.resolver.Resolver instance, or None if dnspython is unavailable.
"""
def _build_resolver(
    *,
    timeout: float = 4.0,
    nameservers: list[str] | None = None,
) -> Any:
    if not _HAS_DNSPYTHON:
        return None
    resolver = dns.resolver.Resolver(configure=True)
    effective_lifetime = max(0.25, float(timeout))
    resolver.timeout = min(effective_lifetime, 1.5)
    resolver.lifetime = effective_lifetime
    if nameservers:
        resolver.nameservers = list(nameservers)
    return resolver


"""
Performs a thread-safe fallback A or AAAA address lookup using a bounded future timeout.
Input:
- qname (str): Domain name to resolve.
- rdtype (str): DNS record type ('A' or 'AAAA').
- timeout (float): Maximum lookup timeout in seconds.
Output:
- tuple[list[str], str]: Tuple containing (list of resolved IP addresses, lookup outcome string).
"""
def _fallback_addr_lookup(qname: str, rdtype: str, timeout: float) -> tuple[list[str], str]:
    family = socket.AF_INET if rdtype == "A" else socket.AF_INET6

    def _lookup() -> list[str]:
        addrs: list[str] = []
        infos = socket.getaddrinfo(qname, None, family=family, type=socket.SOCK_STREAM)
        for info in infos:
            sockaddr = info[4]
            if sockaddr:
                ip_str = str(sockaddr[0]).split("%", 1)[0]
                if ip_str and ip_str not in addrs:
                    addrs.append(ip_str)
        return addrs

    try:
        fut = _DNS_FALLBACK_POOL.submit(_lookup)
        addrs = fut.result(timeout=max(0.25, float(timeout)))
        return (addrs, "ok") if addrs else ([], "no_answer")
    except FuturesTimeoutError:
        return [], "timeout"
    except socket.gaierror:
        return [], "nxdomain_or_no_answer"
    except OSError:
        return [], "error"


"""
Queries a single DNS record type for a domain and returns the extracted values and outcome status.
Input:
- resolver (Any): Configured dnspython Resolver instance, or None to use socket fallback for A/AAAA.
- qname (str): Target domain name to query.
- rdtype (str): DNS record type (e.g., 'A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME').
- timeout (float): Query lifetime timeout in seconds (default: 4.0).
Output:
- tuple[list[str], str]: Tuple containing (list of unique record values, outcome status string).
"""
def _query_record_type(
    resolver: Any,
    qname: str,
    rdtype: str,
    *,
    timeout: float = 4.0,
) -> tuple[list[str], str]:
    if not _HAS_DNSPYTHON or resolver is None:
        if rdtype in {"A", "AAAA"}:
            return _fallback_addr_lookup(qname, rdtype, timeout)
        return [], "dnspython_unavailable"

    try:
        answers = resolver.resolve(qname, rdtype, lifetime=max(0.25, float(timeout)))
        values: list[str] = []
        for rdata in answers:
            if rdtype == "TXT" and hasattr(rdata, "strings"):
                parts = [
                    p.decode("utf-8", errors="replace") if isinstance(p, bytes) else str(p)
                    for p in rdata.strings
                ]
                text = "".join(parts).strip()
            else:
                text = rdata.to_text().strip().rstrip(".")
            if text and text not in values:
                values.append(text)
        return values, "ok"
    except dns.resolver.NoAnswer:
        return [], "no_answer"
    except dns.resolver.NXDOMAIN:
        return [], "nxdomain"
    except dns.resolver.NoNameservers:
        return [], "no_nameservers"
    except dns.exception.Timeout:
        return [], "timeout"
    except Exception as exc:  # noqa: BLE001
        return [], f"error:{type(exc).__name__}"


"""
Creates a defensive deep copy of a DNS record snapshot dictionary.
Input:
- cached (dict[str, Any]): Source DNS snapshot dictionary to clone.
- is_cached (bool): Value to assign to the 'cached' flag in the cloned snapshot.
Output:
- dict[str, Any]: Cloned DNS snapshot dictionary.
"""
def _clone_snapshot(cached: dict[str, Any], *, is_cached: bool) -> dict[str, Any]:
    return {
        "domain": cached["domain"],
        "records": {k: list(v) for k, v in cached["records"].items()},
        "outcomes": dict(cached["outcomes"]),
        "dmarc": list(cached["dmarc"]),
        "dmarc_queried": list(cached.get("dmarc_queried") or []),
        "dmac_matches": list(cached["dmac_matches"]),
        "cached": is_cached,
    }


"""
Retrieves a non-expired DNS snapshot from the thread-safe in-memory cache.
Input:
- cache_key (str): Cache lookup key encoding target domain, record types, nameservers, and DMAC flag.
- ttl_seconds (float): Configured cache time-to-live in seconds; values <= 0 disable cache reads.
Output:
- dict[str, Any] | None: Cloned DNS snapshot dictionary if valid, otherwise None.
"""
def _get_cached_dns(cache_key: str, ttl_seconds: float) -> dict[str, Any] | None:
    if ttl_seconds <= 0.0:
        return None
    now = time.monotonic()
    with _CACHE_LOCK:
        entry = _DNS_CACHE.get(cache_key)
        if entry is None:
            return None
        expires_at, cached = entry
        if now >= expires_at:
            _DNS_CACHE.pop(cache_key, None)
            return None
        return _clone_snapshot(cached, is_cached=True)


"""
Stores a defensive copy of a DNS snapshot in the thread-safe in-memory cache with a TTL expiration.
Input:
- cache_key (str): Cache storage key.
- snapshot (dict[str, Any]): DNS snapshot dictionary to cache.
- ttl_seconds (float): Time-to-live in seconds; values <= 0 disable cache writes.
"""
def _set_cached_dns(
    cache_key: str,
    snapshot: dict[str, Any],
    ttl_seconds: float,
) -> None:
    if ttl_seconds <= 0.0:
        return
    with _CACHE_LOCK:
        _DNS_CACHE[cache_key] = (
            time.monotonic() + ttl_seconds,
            _clone_snapshot(snapshot, is_cached=False),
        )


"""
Returns a per-cache-key lock so identical concurrent DNS lookups coalesce.
Input:
- cache_key (str): Cache lookup key identifying the in-flight query.
Output:
- threading.Lock: Dedicated threading.Lock instance for the given cache key.
"""
def _get_inflight_lock(cache_key: str) -> threading.Lock:
    with _INFLIGHT_META_LOCK:
        lock = _INFLIGHT_LOCKS.get(cache_key)
        if lock is None:
            lock = threading.Lock()
            _INFLIGHT_LOCKS[cache_key] = lock
        return lock


"""
Executes live DNS queries for the requested record types and optional DMARC/DMAC records without reading cache.
Input:
- target (str): Normalized target domain name to query.
- normalized_types (tuple[str, ...]): Deduplicated uppercase tuple of DNS record types to query.
- timeout (float): Query timeout in seconds.
- nameservers (list[str] | None): Optional list of custom DNS nameservers.
- include_dmac (bool): Whether to additionally query _dmac.<target> TXT records (default: False).
Output:
- dict[str, Any]: Dictionary containing domain, records, outcomes, DMARC records, DMAC matches, and cache status.
"""
def _collect_dns_records_uncached(
    target: str,
    normalized_types: tuple[str, ...],
    *,
    timeout: float,
    nameservers: list[str] | None,
    include_dmac: bool = False,
) -> dict[str, Any]:
    resolver = _build_resolver(timeout=timeout, nameservers=nameservers)
    records: dict[str, list[str]] = {}
    outcomes: dict[str, str] = {}

    for upper_type in normalized_types:
        vals, status = _query_record_type(resolver, target, upper_type, timeout=timeout)
        records[upper_type] = vals
        outcomes[upper_type] = status

    dmarc_records: list[str] = []
    dmarc_names_checked: list[str] = []
    is_active = bool(records.get("A") or records.get("AAAA") or records.get("CNAME"))

    if is_active or records.get("MX"):
        reg_domain = _extract_registrable_domain(target)
        dmarc_candidates = [f"_dmarc.{target}"]
        if reg_domain and reg_domain != target:
            dmarc_candidates.append(f"_dmarc.{reg_domain}")

        for q_name in dmarc_candidates:
            dmarc_names_checked.append(q_name)
            vals, _ = _query_record_type(resolver, q_name, "TXT", timeout=timeout)
            for item in vals:
                if "dmarc" in item.lower() or item.lower().startswith("v=dmarc1"):
                    if item not in dmarc_records:
                        dmarc_records.append(item)
            if dmarc_records:
                break

    dmac_matches: list[str] = []
    for txt_val in records.get("TXT", []):
        if "dmac" in txt_val.lower() and txt_val not in dmac_matches:
            dmac_matches.append(txt_val)
    if include_dmac:
        dmac_q_vals, _ = _query_record_type(resolver, f"_dmac.{target}", "TXT", timeout=timeout)
        for dmac_val in dmac_q_vals:
            if dmac_val not in dmac_matches:
                dmac_matches.append(dmac_val)

    return {
        "domain": target,
        "records": records,
        "outcomes": outcomes,
        "dmarc": dmarc_records,
        "dmarc_queried": dmarc_names_checked,
        "dmac_matches": dmac_matches,
        "cached": False,
    }


"""
Collects A, AAAA, MX, NS, TXT, CNAME, and optional DMARC/DMAC DNS records with caching and single-flight coalescing.
Input:
- domain (str): Target domain or subdomain name to query.
- record_types (tuple[str, ...] | list[str]): Collection of DNS record types to resolve (default: DEFAULT_RECORD_TYPES).
- timeout (float): Network timeout in seconds per DNS query (default: 4.0).
- nameservers (list[str] | None): Optional list of custom DNS nameserver IP addresses (default: None).
- include_dmac (bool): Whether to perform explicit _dmac.<domain> TXT lookups (default: False).
- use_cache (bool): Whether to use the thread-safe in-memory DNS cache (default: True).
- cache_ttl_seconds (float): Cache entry time-to-live in seconds (default: DEFAULT_CACHE_TTL_SECONDS).
Output:
- dict[str, Any]: Dictionary containing resolved DNS records, query outcomes, DMARC entries, and DMAC matches.
"""
def collect_dns_records(
    domain: str,
    *,
    record_types: tuple[str, ...] | list[str] = DEFAULT_RECORD_TYPES,
    timeout: float = 4.0,
    nameservers: list[str] | None = None,
    include_dmac: bool = False,
    use_cache: bool = True,
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
) -> dict[str, Any]:
    target = _clean_host(domain)
    if not target:
        return {"domain": target, "records": {}, "dmarc": [], "dmac_matches": []}

    normalized_types = tuple(
        dict.fromkeys(str(r).strip().upper() for r in record_types if str(r).strip())
    )
    ns_key = ",".join(sorted(str(ns).strip() for ns in (nameservers or []) if str(ns).strip()))
    cache_key = f"{target}|{','.join(sorted(normalized_types))}|{ns_key}|dmac={int(bool(include_dmac))}"

    if use_cache:
        cached = _get_cached_dns(cache_key, cache_ttl_seconds)
        if cached is not None:
            return cached

        inflight_lock = _get_inflight_lock(cache_key)
        with inflight_lock:
            cached_after_wait = _get_cached_dns(cache_key, cache_ttl_seconds)
            if cached_after_wait is not None:
                return cached_after_wait

            snapshot = _collect_dns_records_uncached(
                target,
                normalized_types,
                timeout=timeout,
                nameservers=nameservers,
                include_dmac=include_dmac,
            )
            _set_cached_dns(cache_key, snapshot, cache_ttl_seconds)
            return _clone_snapshot(snapshot, is_cached=False)

    return _collect_dns_records_uncached(
        target,
        normalized_types,
        timeout=timeout,
        nameservers=nameservers,
        include_dmac=include_dmac,
    )


"""
Computes a DNS posture risk score in [0.0, 1.0], triggered risk factors, and email/infrastructure posture flags.
Input:
- dns_data (dict[str, Any]): Collected DNS snapshot dictionary returned by collect_dns_records().
- root_ips (set[str] | None): Optional set of A/AAAA IP addresses belonging to the root domain (default: None).
Output:
- tuple[float, list[str], dict[str, Any]]: Tuple containing (clamped risk score, triggered factor strings, posture summary).
"""
def _score_dns_profile(
    dns_data: dict[str, Any],
    *,
    root_ips: set[str] | None = None,
) -> tuple[float, list[str], dict[str, Any]]:
    records = dns_data.get("records") or {}
    a_list = records.get("A") or []
    aaaa_list = records.get("AAAA") or []
    mx_list = records.get("MX") or []
    ns_list = records.get("NS") or []
    txt_list = records.get("TXT") or []
    cname_list = records.get("CNAME") or []
    dmarc_list = dns_data.get("dmarc") or []
    dmac_matches = dns_data.get("dmac_matches") or []

    has_a = len(a_list) > 0
    has_aaaa = len(aaaa_list) > 0
    has_mx = len(mx_list) > 0
    has_ns = len(ns_list) > 0
    has_cname = len(cname_list) > 0
    has_spf = any("v=spf1" in t.lower() for t in txt_list)
    has_dmarc = len(dmarc_list) > 0
    has_dmac = len(dmac_matches) > 0

    is_active = has_a or has_aaaa or has_cname
    score = 0.0
    factors: list[str] = []

    if is_active:
        score += 0.35
        factors.append("active_dns_resolution")
    else:
        factors.append("no_active_a_aaaa_or_cname")

    if has_mx:
        score += 0.20
        factors.append("has_mx_records")
        if not has_spf:
            score += 0.10
            factors.append("mx_without_spf")
        if not has_dmarc:
            score += 0.10
            factors.append("mx_without_dmarc")
    elif is_active and not has_dmarc:
        score += 0.05
        factors.append("missing_dmarc")

    if has_dmac:
        score += 0.10
        factors.append("dmac_token_observed")

    if has_cname and not has_ns:
        score += 0.05
        factors.append("cname_without_ns")

    ip_set = set(a_list) | set(aaaa_list)
    shared_root_ips: list[str] = []
    if root_ips and ip_set:
        shared_root_ips = sorted(ip_set & root_ips)
        if shared_root_ips:
            score += 0.10
            factors.append("shares_ip_with_root")

    posture = {
        "is_active": is_active,
        "has_a": has_a,
        "has_aaaa": has_aaaa,
        "has_mx": has_mx,
        "has_ns": has_ns,
        "has_cname": has_cname,
        "has_spf": has_spf,
        "has_dmarc": has_dmarc,
        "has_dmac": has_dmac,
        "shared_root_ips": shared_root_ips,
    }
    return round(_clamp01(score), 4), factors, posture


"""
Resolves all A and AAAA IP addresses associated with the root domain.
Input:
- root_domain (str): Target root domain name to resolve.
- timeout (float): DNS query timeout in seconds (default: 4.0).
- nameservers (list[str] | None): Optional list of custom DNS nameserver IP addresses (default: None).
- use_cache (bool): Whether to read from and write to the in-memory DNS cache (default: True).
- cache_ttl_seconds (float): Cache entry time-to-live in seconds (default: DEFAULT_CACHE_TTL_SECONDS).
Output:
- set[str]: Set of resolved IPv4 and IPv6 address strings for the root domain.
"""
def resolve_root_ips(
    root_domain: str,
    *,
    timeout: float = 4.0,
    nameservers: list[str] | None = None,
    use_cache: bool = True,
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
) -> set[str]:
    clean_root = _clean_host(root_domain)
    if not clean_root:
        return set()
    root_dns = collect_dns_records(
        clean_root,
        record_types=("A", "AAAA"),
        timeout=timeout,
        nameservers=nameservers,
        use_cache=use_cache,
        cache_ttl_seconds=cache_ttl_seconds,
    )
    root_recs = root_dns.get("records") or {}
    return set(root_recs.get("A") or []) | set(root_recs.get("AAAA") or [])


"""
Runs DNS record and posture analysis on a candidate domain and returns a normalized CheckResult.
Input:
- candidate (str): Candidate domain or subdomain to evaluate.
- root_domain (str): Reference root domain used for IP overlap comparison (default: "").
- record_types (tuple[str, ...] | list[str]): Collection of DNS record types to query (default: DEFAULT_RECORD_TYPES).
- timeout (float): DNS query timeout in seconds (default: 4.0).
- nameservers (list[str] | None): Optional list of custom DNS nameserver IP addresses (default: None).
- include_dmac (bool): Whether to query _dmac.<candidate> TXT records (default: False).
- root_ips (set[str] | list[str] | None): Optional pre-resolved IP addresses of the root domain (default: None).
- use_cache (bool): Whether to use the thread-safe in-memory DNS cache (default: True).
- cache_ttl_seconds (float): Cache entry time-to-live in seconds (default: DEFAULT_CACHE_TTL_SECONDS).
- weight_base (float): Base scoring weight assigned to this control (default: DEFAULT_WEIGHT_BASE).
- crit_threshold (float): Score threshold at or above which the finding is marked critical (default: DEFAULT_CRIT_THRESHOLD).
Output:
- CheckResult: Normalized check result containing status, DNS risk score, weight, critical flag, and DNS details.
"""
def run_dns_check(
    candidate: str,
    root_domain: str = "",
    *,
    record_types: tuple[str, ...] | list[str] = DEFAULT_RECORD_TYPES,
    timeout: float = 4.0,
    nameservers: list[str] | None = None,
    include_dmac: bool = False,
    root_ips: set[str] | list[str] | None = None,
    use_cache: bool = True,
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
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

    dns_data = collect_dns_records(
        target,
        record_types=record_types,
        timeout=timeout,
        nameservers=nameservers,
        include_dmac=include_dmac,
        use_cache=use_cache,
        cache_ttl_seconds=cache_ttl_seconds,
    )

    resolved_root_ips: set[str] = set(root_ips) if root_ips is not None else set()
    if root_ips is None and clean_root and clean_root != target:
        resolved_root_ips = resolve_root_ips(
            clean_root,
            timeout=timeout,
            nameservers=nameservers,
            use_cache=use_cache,
            cache_ttl_seconds=cache_ttl_seconds,
        )

    risk_score, factors, posture = _score_dns_profile(
        dns_data,
        root_ips=resolved_root_ips,
    )

    outcomes = dns_data.get("outcomes") or {}
    all_errored = bool(outcomes) and all(
        str(st).startswith("error") or st in {"timeout", "no_nameservers", "dnspython_unavailable"}
        for st in outcomes.values()
    )

    if all_errored and not posture["is_active"]:
        status = "degraded"
        effective_weight = round(weight_base * 0.35, 4)
    else:
        status = "ok"
        effective_weight = round(weight_base * (1.0 if posture["is_active"] else 0.5), 4)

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
            "candidate": target,
            "root_domain": clean_root,
            "dnspython_enabled": _HAS_DNSPYTHON,
            "posture": posture,
            "factors": factors,
            "dmarc": dns_data.get("dmarc") or [],
            "dmac_matches": dns_data.get("dmac_matches") or [],
            "outcomes": outcomes,
            "records": dns_data.get("records") or {},
        },
    )


@dataclass
class DnsCheckTask:
    """Callable DNS check task wrapper for parallel worker execution."""

    record_types: tuple[str, ...] = DEFAULT_RECORD_TYPES
    timeout: float = 4.0
    nameservers: list[str] | None = None
    include_dmac: bool = False
    root_ips: set[str] | None = field(default=None)
    use_cache: bool = True
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS
    weight_base: float = DEFAULT_WEIGHT_BASE
    crit_threshold: float = DEFAULT_CRIT_THRESHOLD
    _resolved_root_domains: set[str] = field(default_factory=set, init=False, repr=False)
    _root_lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    """
    Resolves and caches the root domain IP addresses once per task instance in a thread-safe manner.
    Input:
    - clean_root (str): Normalized root domain string.
    Output:
    - set[str] | None: Set of resolved root IP addresses, or None if root domain is empty.
    """
    def _ensure_root_ips(self, clean_root: str) -> set[str] | None:
        if self.root_ips is not None:
            return self.root_ips
        if not clean_root:
            return None
        with self._root_lock:
            if clean_root not in self._resolved_root_domains:
                self.root_ips = resolve_root_ips(
                    clean_root,
                    timeout=self.timeout,
                    nameservers=self.nameservers,
                    use_cache=self.use_cache,
                    cache_ttl_seconds=self.cache_ttl_seconds,
                )
                self._resolved_root_domains.add(clean_root)
        return self.root_ips

    """
    Executes the DNS record and posture check for a single 'runs' entry dictionary.
    Input:
    - entry (dict[str, Any]): Run entry dictionary containing candidate and target domain metadata.
    Output:
    - CheckResult: Normalized DNS check result for the entry.
    """
    def __call__(self, entry: dict[str, Any]) -> CheckResult:
        candidate = str(entry.get("candidate") or "")
        root_domain = str(entry.get("root_domain") or entry.get("target") or "")
        clean_root = _clean_host(root_domain)
        effective_root_ips = self._ensure_root_ips(clean_root)

        return run_dns_check(
            candidate=candidate,
            root_domain=root_domain,
            record_types=self.record_types,
            timeout=self.timeout,
            nameservers=self.nameservers,
            include_dmac=self.include_dmac,
            root_ips=effective_root_ips,
            use_cache=self.use_cache,
            cache_ttl_seconds=self.cache_ttl_seconds,
            weight_base=self.weight_base,
            crit_threshold=self.crit_threshold,
        )