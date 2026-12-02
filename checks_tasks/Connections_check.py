"""HTTP/HTTPS connection and redirect chain check for candidate risk scoring."""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from pathlib import Path
import ssl
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from init_archive import update_run
from score_calculator import CheckResult

CONTROL_NAME = "Connections_check"
DEFAULT_WEIGHT_BASE = 1.15
DEFAULT_CRIT_THRESHOLD = 0.85

DEFAULT_HEADERS: dict[str, str] = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "User-Agent": "Mozilla/5.0 (compatible; ConnectionAnalyzer/1.0)",
}

_CACHE_LOCK = threading.Lock()
_CONN_CACHE: dict[str, dict[str, Any]] = {}


class _NoRedirectHandler(HTTPRedirectHandler):
    """Prevent urllib from following redirects automatically so hops can be logged."""

    """
    Prevents urllib from following HTTP redirects automatically so individual hops can be recorded.
    Input:
    - req (Any): Original urllib request object.
    - fp (Any): File-like response stream.
    - code (int): HTTP redirect status code.
    - msg (str): HTTP status message.
    - headers (Any): Response headers mapping.
    - newurl (str): Target redirect URL.
    """
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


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
Extracts a normalized lowercase hostname from a full URL or bare host string.
Input:
- url_or_host (str): URL or hostname string to extract the host from.
Output:
- str: Cleaned lowercase hostname string, or an empty string if invalid.
"""
def _extract_host(url_or_host: str) -> str:
    text = url_or_host.strip()
    if not text:
        return ""
    if "://" in text:
        parsed = urlparse(text)
        return _clean_host(parsed.hostname or "")
    return _clean_host(text.split("/", 1)[0])


"""
Builds candidate probe URLs from a bare hostname or an already-qualified URL.
Input:
- candidate (str): Target hostname or URL string.
- schemes (tuple[str, ...]): Ordered tuple of URI schemes (e.g., ('https', 'http')) to prepend when no scheme is present.
Output:
- list[str]: List of candidate URLs to probe.
"""
def _build_initial_urls(candidate: str, schemes: tuple[str, ...]) -> list[str]:
    raw = candidate.strip()
    if "://" in raw:
        return [raw]
    host = _clean_host(raw)
    if not host:
        return []
    return [f"{scheme}://{host}/" for scheme in schemes if scheme]


"""
Probes HTTP/HTTPS reachability for a candidate and records each hop in its redirect chain.
Input:
- candidate (str): Target hostname or URL to probe.
- schemes (tuple[str, ...]): Ordered URI schemes to attempt when candidate lacks a scheme (default: ('https', 'http')).
- max_redirects (int): Maximum number of HTTP redirects to follow per scheme (default: 8).
- timeout (float): Network timeout in seconds per HTTP request (default: 5.0).
- verify_tls (bool): Whether to enforce TLS certificate and hostname verification (default: False).
Output:
- dict[str, Any]: Dictionary containing reachability status, URLs, HTTP status, redirect metrics, hop details, and latency.
"""
def probe_connection_chain(
    candidate: str,
    *,
    schemes: tuple[str, ...] = ("https", "http"),
    max_redirects: int = 8,
    timeout: float = 5.0,
    verify_tls: bool = False,
) -> dict[str, Any]:
    urls_to_try = _build_initial_urls(candidate, schemes)
    if not urls_to_try:
        return {
            "reachable": False,
            "initial_url": None,
            "final_url": None,
            "http_status": None,
            "redirect_count": 0,
            "redirect_loop": False,
            "hops": [],
            "distinct_hosts": [],
            "total_latency_ms": 0.0,
            "error": "invalid_candidate",
        }

    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    opener = build_opener(HTTPSHandler(context=ctx), _NoRedirectHandler())
    last_error: str | None = None

    for start_url in urls_to_try:
        current_url = start_url
        hops: list[dict[str, Any]] = []
        visited_urls: set[str] = {current_url}
        redirect_loop = False
        final_status: int | None = None
        final_url: str | None = current_url
        total_ms = 0.0
        reached_any = False

        for hop_idx in range(max_redirects + 1):
            req = Request(current_url, headers=DEFAULT_HEADERS, method="GET")
            t0 = time.perf_counter()
            try:
                with opener.open(req, timeout=timeout) as resp:
                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    total_ms += elapsed_ms
                    reached_any = True
                    code = int(getattr(resp, "status", None) or resp.getcode() or 200)
                    final_status = code
                    final_url = resp.geturl() or current_url
                    hops.append(
                        {
                            "hop": hop_idx + 1,
                            "url": current_url,
                            "status_code": code,
                            "location": None,
                            "resolved_url": final_url,
                            "latency_ms": elapsed_ms,
                        }
                    )
                    break
            except HTTPError as http_err:
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                total_ms += elapsed_ms
                reached_any = True
                code = int(http_err.code)
                final_status = code
                final_url = http_err.geturl() or current_url
                location = http_err.headers.get("Location") if http_err.headers else None

                hops.append(
                    {
                        "hop": hop_idx + 1,
                        "url": current_url,
                        "status_code": code,
                        "location": location,
                        "resolved_url": final_url,
                        "latency_ms": elapsed_ms,
                    }
                )

                if code in {301, 302, 303, 307, 308} and location:
                    next_url = urljoin(current_url, location.strip())
                    if next_url in visited_urls:
                        redirect_loop = True
                        final_url = next_url
                        break
                    if hop_idx >= max_redirects:
                        final_url = next_url
                        break
                    visited_urls.add(next_url)
                    current_url = next_url
                    final_url = next_url
                    continue
                break
            except (URLError, TimeoutError, OSError, ValueError) as exc:
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                total_ms += elapsed_ms
                last_error = f"{type(exc).__name__}: {exc}"
                break

        if reached_any:
            distinct_hosts: list[str] = []
            for h in hops:
                for u in (h.get("url"), h.get("location"), h.get("resolved_url")):
                    if isinstance(u, str) and u:
                        host_val = _extract_host(u)
                        if host_val and host_val not in distinct_hosts:
                            distinct_hosts.append(host_val)

            redirect_count = sum(
                1
                for h in hops
                if int(h.get("status_code") or 0) in {301, 302, 303, 307, 308}
            )
            return {
                "reachable": True,
                "initial_url": start_url,
                "final_url": final_url,
                "http_status": final_status,
                "redirect_count": redirect_count,
                "redirect_loop": redirect_loop,
                "hops": hops,
                "distinct_hosts": distinct_hosts,
                "total_latency_ms": round(total_ms, 2),
                "error": None,
            }

    return {
        "reachable": False,
        "initial_url": urls_to_try[0],
        "final_url": None,
        "http_status": None,
        "redirect_count": 0,
        "redirect_loop": False,
        "hops": [],
        "distinct_hosts": [],
        "total_latency_ms": 0.0,
        "error": last_error or "connection_failed",
    }


"""
Computes a connection and redirect risk score in [0.0, 1.0], triggered risk factors, and a routing summary.
Input:
- conn_info (dict[str, Any]): Connection probe result dictionary returned by probe_connection_chain().
- candidate (str): Candidate hostname or URL being evaluated.
- root_domain (str): Reference root domain used to detect redirects back to the target brand (default: "").
Output:
- tuple[float, list[str], dict[str, Any]]: Tuple containing (clamped risk score, triggered factor strings, routing summary).
"""
def _score_connection_profile(
    conn_info: dict[str, Any],
    *,
    candidate: str,
    root_domain: str = "",
) -> tuple[float, list[str], dict[str, Any]]:
    score = 0.0
    factors: list[str] = []

    cand_host = _extract_host(candidate)
    root_host = _extract_host(root_domain)
    final_host = _extract_host(str(conn_info.get("final_url") or ""))
    distinct_hosts = [str(h) for h in (conn_info.get("distinct_hosts") or [])]
    redirect_count = int(conn_info.get("redirect_count") or 0)
    redirect_loop = bool(conn_info.get("redirect_loop"))
    total_latency_ms = float(conn_info.get("total_latency_ms") or 0.0)
    reachable = bool(conn_info.get("reachable"))

    external_hosts = [
        h for h in distinct_hosts if h and h != cand_host and h != root_host
    ]
    redirects_to_root = bool(
        root_host
        and cand_host != root_host
        and (final_host == root_host or root_host in distinct_hosts)
    )
    redirects_external = bool(external_hosts)

    if not reachable:
        factors.append("unreachable_or_no_http_response")
        return 0.0, factors, {
            "reachable": False,
            "redirects_to_root": False,
            "redirects_external": False,
            "external_hosts": [],
        }

    score += 0.20
    factors.append("live_http_endpoint")

    if redirect_loop:
        score += 0.30
        factors.append("redirect_loop_detected")
    elif redirect_count >= 4:
        score += 0.25
        factors.append(f"long_redirect_chain_{redirect_count}_hops")
    elif redirect_count >= 2:
        score += 0.15
        factors.append(f"multi_hop_redirect_{redirect_count}_hops")
    elif redirect_count == 1:
        score += 0.05
        factors.append("single_redirect")

    if redirects_to_root:
        score += 0.25
        factors.append("redirects_to_root_domain")

    if redirects_external:
        score += 0.20
        factors.append("redirects_to_external_domain")

    if total_latency_ms >= 3000.0:
        score += 0.05
        factors.append("high_connection_latency")

    summary = {
        "reachable": True,
        "final_host": final_host or None,
        "redirects_to_root": redirects_to_root,
        "redirects_external": redirects_external,
        "external_hosts": external_hosts,
    }
    return round(_clamp01(score), 4), factors, summary


"""
Evaluates HTTP/HTTPS reachability and redirect chain behavior for a candidate domain.
Input:
- candidate (str): Candidate domain or URL to inspect.
- root_domain (str): Reference root domain used to identify root redirects (default: "").
- online (bool): Whether live network HTTP/HTTPS probing is permitted (default: True).
- schemes (tuple[str, ...]): Ordered URI schemes to probe when candidate has no scheme (default: ('https', 'http')).
- max_redirects (int): Maximum number of redirect hops to follow (default: 8).
- timeout (float): Network timeout in seconds per HTTP request (default: 5.0).
- verify_tls (bool): Whether to verify TLS certificates during HTTPS requests (default: False).
- cached_result (dict[str, Any] | None): Optional pre-fetched connection probe dictionary (default: None).
- use_cache (bool): Whether to read from and write to the thread-safe in-memory connection cache (default: True).
- weight_base (float): Base scoring weight assigned to this control (default: DEFAULT_WEIGHT_BASE).
- crit_threshold (float): Score threshold at or above which the finding is marked critical (default: DEFAULT_CRIT_THRESHOLD).
- db_path (str | Path | None): Optional SQLite archive path for persisting HTTP status and final URL (default: None).
- run_id (int | None): Optional run ID in the SQLite archive to update with connection metadata (default: None).
Output:
- CheckResult: Normalized check result containing status, risk score, weight, critical flag, and connection details.
"""
def run_connections_check(
    candidate: str,
    root_domain: str = "",
    *,
    online: bool = True,
    schemes: tuple[str, ...] = ("https", "http"),
    max_redirects: int = 8,
    timeout: float = 5.0,
    verify_tls: bool = False,
    cached_result: dict[str, Any] | None = None,
    use_cache: bool = True,
    weight_base: float = DEFAULT_WEIGHT_BASE,
    crit_threshold: float = DEFAULT_CRIT_THRESHOLD,
    db_path: str | Path | None = None,
    run_id: int | None = None,
) -> CheckResult:
    cand_host = _extract_host(candidate)
    root_host = _extract_host(root_domain)

    if not cand_host:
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
                "root_domain": root_host,
                "reason": "empty_or_invalid_candidate",
            },
        )

    cache_key = f"{cand_host}|{','.join(schemes)}|{int(max_redirects)}|tls={bool(verify_tls)}"
    conn_info: dict[str, Any] | None = None
    source_type = "none"

    if isinstance(cached_result, dict) and cached_result:
        conn_info = dict(cached_result)
        source_type = "provided_cache"
    elif use_cache:
        with _CACHE_LOCK:
            memo = _CONN_CACHE.get(cache_key)
            if memo is not None:
                conn_info = dict(memo)
                source_type = "memory_cache"

    if conn_info is None and not online:
        return CheckResult(
            control=CONTROL_NAME,
            status="skipped",
            score=None,
            weight=0.0,
            weight_base=weight_base,
            critical=False,
            crit_threshold=crit_threshold,
            details={
                "candidate": cand_host,
                "root_domain": root_host,
                "reason": "offline_mode_no_cached_connection_data",
            },
        )

    if conn_info is None:
        conn_info = probe_connection_chain(
            candidate,
            schemes=schemes,
            max_redirects=max_redirects,
            timeout=timeout,
            verify_tls=verify_tls,
        )
        source_type = "http_live"
        if use_cache:
            with _CACHE_LOCK:
                _CONN_CACHE[cache_key] = dict(conn_info)

    risk_score, factors, summary = _score_connection_profile(
        conn_info,
        candidate=candidate,
        root_domain=root_host,
    )

    if db_path is not None and run_id is not None:
        run_updates: dict[str, Any] = {}
        if conn_info.get("http_status") is not None:
            run_updates["http_status"] = int(conn_info["http_status"])
        if conn_info.get("final_url"):
            run_updates["final_url"] = str(conn_info["final_url"])
        if run_updates:
            update_run(db_path, int(run_id), run_updates)

    if conn_info.get("reachable"):
        status = "ok"
        effective_weight = round(weight_base, 4)
    else:
        status = "degraded"
        effective_weight = round(weight_base * 0.35, 4)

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
            "candidate": cand_host,
            "root_domain": root_host,
            "source": source_type,
            "summary": summary,
            "factors": factors,
            "connection": conn_info,
        },
    )


@dataclass
class ConnectionsCheckTask:
    """Callable connection and redirect chain check task for parallel workers."""

    online: bool = True
    schemes: tuple[str, ...] = ("https", "http")
    max_redirects: int = 8
    timeout: float = 5.0
    verify_tls: bool = False
    use_cache: bool = True
    weight_base: float = DEFAULT_WEIGHT_BASE
    crit_threshold: float = DEFAULT_CRIT_THRESHOLD
    db_path: str | Path | None = None
    cached_results: dict[str, dict[str, Any]] = field(default_factory=dict)

    """
    Executes the connection and redirect chain check on a single 'runs' entry dictionary.
    Input:
    - entry (dict[str, Any]): Run entry dictionary containing candidate, target, and optional execution flags.
    Output:
    - CheckResult: Normalized connection check result for the entry.
    """
    def __call__(self, entry: dict[str, Any]) -> CheckResult:
        run_id = entry.get("id")
        candidate = str(entry.get("candidate") or "")
        root_domain = str(entry.get("root_domain") or entry.get("target") or "")
        entry_online = (
            self.online
            if "online" not in entry
            else bool(entry.get("online"))
        )
        host_key = _extract_host(candidate)
        cached = self.cached_results.get(candidate) or self.cached_results.get(host_key)

        return run_connections_check(
            candidate=candidate,
            root_domain=root_domain,
            online=entry_online,
            schemes=self.schemes,
            max_redirects=self.max_redirects,
            timeout=self.timeout,
            verify_tls=self.verify_tls,
            cached_result=cached,
            use_cache=self.use_cache,
            weight_base=self.weight_base,
            crit_threshold=self.crit_threshold,
            db_path=self.db_path,
            run_id=int(run_id) if run_id is not None else None,
        )