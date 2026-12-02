"""NLP similarity check comparing candidate context and keywords against root domain."""

from __future__ import annotations

from dataclasses import dataclass, field
from difflib import SequenceMatcher
import logging
from pathlib import Path
import re
import ssl
import threading
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from init_archive import update_run_nlp
from load_nlp import NlpEngine, extract_html_text, extract_root_reference
from score_calculator import CheckResult

logger = logging.getLogger(__name__)

CONTROL_NAME = "check_NLP"
DEFAULT_WEIGHT_BASE = 1.25
DEFAULT_CRIT_THRESHOLD = 0.85

DEFAULT_HEADERS: dict[str, str] = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9,it;q=0.8",
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/126.0.0.0 Safari/537.36"
    ),
}

_BLOCKED_HTTP_PREFIXES: tuple[str, ...] = (
    "http_401",
    "http_403",
    "http_404",
    "http_410",
    "http_429",
    "http_500",
    "http_502",
    "http_503",
    "http_504",
)

_ROOT_REF_LOCK = threading.Lock()
_ROOT_REF_CACHE: dict[str, tuple[str, list[str]]] = {}


"""
Clamps a numeric value into the closed interval [0.0, 1.0].
Input:
- value (float): Numeric value to clamp.
Output:
- float: Clamped value within [0.0, 1.0].
"""
def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


"""
Normalizes a domain or hostname string to lowercase without wildcard prefixes or trailing dots.
Input:
- host (str): Raw domain or hostname string to normalize.
Output:
- str: Cleaned and normalized domain or host string.
"""
def _clean_host(host: str) -> str:
    cleaned = host.strip().lower().rstrip(".")
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    return cleaned


"""
Extracts normalized alphanumeric tokens longer than one character from a phrase.
Input:
- phrase (str): Context phrase or keyword string to tokenize.
Output:
- set[str]: Set of normalized lowercase alphanumeric tokens.
"""
def _tokenize_phrase(phrase: str) -> set[str]:
    cleaned = re.sub(r"[^a-z0-9\s]+", " ", phrase.lower())
    return {tok for tok in cleaned.split() if len(tok) > 1}


"""
Normalizes whitespace in a context string, returning an empty string for non-string inputs.
Input:
- value (str | None): Raw context string to normalize.
Output:
- str: Whitespace-collapsed context string, or empty string if invalid.
"""
def _normalize_context(value: str | None) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(value.strip().split())


"""
Normalizes and deduplicates a list of non-empty lowercase keyword strings.
Input:
- keywords (list[str] | None): Optional list of raw keyword strings.
Output:
- list[str]: Order-preserving deduplicated list of cleaned keyword strings.
"""
def _normalize_keywords(keywords: list[str] | None) -> list[str]:
    if not keywords:
        return []
    seen: set[str] = set()
    result: list[str] = []
    for kw in keywords:
        if not isinstance(kw, str):
            continue
        cleaned = " ".join(kw.strip().lower().split())
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


"""
Checks whether a fetch error string corresponds to a blocked, missing, or server error HTTP status.
Input:
- err (str | None): Fetch error or HTTP status string to inspect.
Output:
- bool: True if the error starts with a blocked or server error HTTP status prefix, False otherwise.
"""
def _is_blocked_or_error_status(err: str | None) -> bool:
    if not err:
        return False
    low = err.lower()
    return any(low.startswith(prefix) for prefix in _BLOCKED_HTTP_PREFIXES)


"""
Computes a semantic similarity score in [0.0, 1.0] between root and candidate context phrases.
Input:
- root_context (str): Reference context phrase extracted from the root domain.
- candidate_context (str): Context phrase extracted from the candidate domain.
Output:
- float: Blended sequence and token Jaccard similarity score rounded to 4 decimal places.
"""
def compute_context_similarity(root_context: str, candidate_context: str) -> float:
    root_clean = _normalize_context(root_context).lower()
    cand_clean = _normalize_context(candidate_context).lower()
    if not root_clean or not cand_clean:
        return 0.0
    if root_clean == cand_clean:
        return 1.0

    seq_ratio = SequenceMatcher(None, root_clean, cand_clean).ratio()
    root_tokens = _tokenize_phrase(root_clean)
    cand_tokens = _tokenize_phrase(cand_clean)
    if root_tokens and cand_tokens:
        overlap = len(root_tokens & cand_tokens) / len(root_tokens | cand_tokens)
    else:
        overlap = 0.0

    return round(_clamp01((0.55 * seq_ratio) + (0.45 * overlap)), 4)


"""
Computes keyword overlap similarity in [0.0, 1.0] and returns exact matched keyword terms.
Input:
- root_keywords (list[str]): Reference list of keywords associated with the root domain.
- candidate_keywords (list[str]): List of keywords extracted from the candidate domain.
Output:
- tuple[float, list[str]]: Tuple containing (weighted keyword similarity score, sorted list of exact matched terms).
"""
def compute_keyword_similarity(
    root_keywords: list[str],
    candidate_keywords: list[str],
) -> tuple[float, list[str]]:
    root_set = set(_normalize_keywords(root_keywords))
    cand_set = set(_normalize_keywords(candidate_keywords))
    if not root_set or not cand_set:
        return 0.0, []

    exact_matches = sorted(root_set & cand_set)
    root_tokens: set[str] = set()
    cand_tokens: set[str] = set()
    for term in root_set:
        root_tokens.update(_tokenize_phrase(term))
    for term in cand_set:
        cand_tokens.update(_tokenize_phrase(term))

    jaccard_terms = len(exact_matches) / len(root_set | cand_set)
    token_sim = (
        len(root_tokens & cand_tokens) / len(root_tokens | cand_tokens)
        if (root_tokens and cand_tokens)
        else 0.0
    )

    score = round(_clamp01((0.65 * jaccard_terms) + (0.35 * token_sim)), 4)
    return score, exact_matches


"""
Returns the first non-empty stripped string value found under an ordered tuple of dictionary keys.
Input:
- entry (dict[str, Any]): Dictionary record to inspect.
- keys (tuple[str, ...]): Ordered tuple of candidate keys to check.
Output:
- str | None: First non-empty string value found, or None if none exist.
"""
def _first_non_empty_str(entry: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        val = entry.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


"""
Builds an ordered, deduplicated list of candidate HTTP and HTTPS URLs for HTML page retrieval.
Input:
- host_or_url (str): Target hostname or URL to construct probe URLs from.
- preferred_url (str | None): Optional preferred URL prioritized first (default: None).
Output:
- list[str]: Ordered list of candidate URLs to attempt fetching.
"""
def _build_fetch_urls(
    host_or_url: str,
    preferred_url: str | None = None,
) -> list[str]:
    candidates: list[str] = []

    def _add(u: str | None) -> None:
        if not u:
            return
        trimmed = u.strip()
        if not trimmed:
            return
        if "://" not in trimmed:
            clean_h = _clean_host(trimmed)
            if not clean_h:
                return
            for scheme in ("https", "http"):
                built = f"{scheme}://{clean_h}/"
                if built not in candidates:
                    candidates.append(built)
            return
        if trimmed not in candidates:
            candidates.append(trimmed)

    _add(preferred_url)
    _add(host_or_url)

    clean_host = _clean_host(host_or_url)
    if clean_host and not clean_host.startswith("www."):
        _add(f"https://www.{clean_host}/")
        _add(f"http://www.{clean_host}/")

    return candidates


"""
Safely fetches and decodes the HTML response body for a domain or URL across candidate endpoints.
Input:
- host_or_url (str): Target domain or URL to fetch.
- preferred_url (str | None): Optional preferred URL tried before fallback schemes/hosts (default: None).
- timeout (float): Network timeout in seconds per request attempt (default: 6.0).
- verify_tls (bool): Whether to enforce TLS certificate and hostname verification (default: False).
- max_bytes (int): Maximum number of bytes to read from the response body (default: 1_500_000).
Output:
- tuple[str, str | None]: Tuple containing (decoded HTML string, error reason string or None on success).
"""
def _fetch_page_html(
    host_or_url: str,
    *,
    preferred_url: str | None = None,
    timeout: float = 6.0,
    verify_tls: bool = False,
    max_bytes: int = 1_500_000,
) -> tuple[str, str | None]:
    urls = _build_fetch_urls(host_or_url, preferred_url=preferred_url)
    if not urls:
        return "", "empty_host"

    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    last_err: str | None = None
    for target_url in urls:
        req = Request(target_url, headers=DEFAULT_HEADERS, method="GET")
        try:
            with urlopen(req, timeout=timeout, context=ctx) as resp:
                raw_bytes = resp.read(max_bytes + 1)
                if len(raw_bytes) > max_bytes:
                    raw_bytes = raw_bytes[:max_bytes]
                charset = resp.headers.get_content_charset() if resp.headers else None
                html = raw_bytes.decode(charset or "utf-8", errors="replace")
                if html.strip():
                    return html, None
                last_err = "empty_response_body"
        except HTTPError as exc:
            last_err = f"http_{exc.code}"
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            last_err = f"{type(exc).__name__}:{exc}"

    return "", last_err or "fetch_failed"


"""
Runs NLP context and keyword extraction on candidate HTML or plain text content.
Input:
- engine (NlpEngine): Initialized NLP engine instance used to analyze text.
- candidate_text (str | None): Optional plain text content to analyze (default: None).
- candidate_html (str | None): Optional raw HTML content to clean and analyze (default: None).
- max_chars (int): Maximum character length passed to the NLP engine (default: 4000).
- max_keywords (int): Maximum number of keywords to extract (default: 10).
Output:
- tuple[str, list[str], int, str]: Tuple containing (normalized context, normalized keywords, character count, source type).
"""
def _extract_candidate_analysis(
    engine: NlpEngine,
    *,
    candidate_text: str | None = None,
    candidate_html: str | None = None,
    max_chars: int = 4000,
    max_keywords: int = 10,
) -> tuple[str, list[str], int, str]:
    if candidate_html and candidate_html.strip():
        clean_text = extract_html_text(candidate_html, max_chars=max_chars)
        if not clean_text or not clean_text.strip():
            return "", [], 0, "html_empty"
        analysis = engine.analyze_text(clean_text, max_keywords=max_keywords)
        if not isinstance(analysis, dict):
            return "", [], len(clean_text), "html_invalid_output"
        return (
            _normalize_context(analysis.get("context")),
            _normalize_keywords(analysis.get("keywords")),
            len(clean_text),
            "html",
        )

    if candidate_text and candidate_text.strip():
        normalized = _normalize_context(candidate_text)
        if len(normalized) > max_chars:
            normalized = normalized[:max_chars]
        analysis = engine.analyze_text(normalized, max_keywords=max_keywords)
        if not isinstance(analysis, dict):
            return "", [], len(normalized), "text_invalid_output"
        return (
            _normalize_context(analysis.get("context")),
            _normalize_keywords(analysis.get("keywords")),
            len(normalized),
            "text",
        )

    return "", [], 0, "none"


"""
Resolves reference context and keywords for the root domain from explicit arguments, cache, or live extraction.
Input:
- root_domain (str): Target root domain name.
- engine (NlpEngine | None): Optional NLP engine instance for extracting root reference features.
- root_context (str): Explicit root context phrase if already supplied.
- root_keywords (list[str] | None): Explicit list of root keywords if already supplied.
- online (bool): Whether live network retrieval of the root domain is allowed.
- timeout (float): Network timeout in seconds when fetching the root domain.
- verify_tls (bool): Whether to verify TLS certificates when fetching the root domain.
- max_chars (int): Maximum number of characters extracted from root page content.
- max_keywords (int): Maximum number of keywords extracted for the root reference.
Output:
- tuple[str, list[str]]: Tuple containing (resolved root context string, resolved list of root keywords).
"""
def _resolve_root_reference(
    root_domain: str,
    *,
    engine: NlpEngine | None,
    root_context: str,
    root_keywords: list[str] | None,
    online: bool,
    timeout: float,
    verify_tls: bool,
    max_chars: int,
    max_keywords: int,
) -> tuple[str, list[str]]:
    explicit_ctx = _normalize_context(root_context)
    explicit_kws = _normalize_keywords(root_keywords)
    if explicit_ctx and explicit_kws:
        return explicit_ctx, explicit_kws

    clean_root = _clean_host(root_domain)
    if not clean_root:
        return explicit_ctx, explicit_kws

    with _ROOT_REF_LOCK:
        cached = _ROOT_REF_CACHE.get(clean_root)
        if cached is not None:
            return explicit_ctx or cached[0], explicit_kws or list(cached[1])

    if not online and engine is None:
        return explicit_ctx, explicit_kws

    ref = extract_root_reference(
        clean_root,
        engine=engine,
        online=online,
        timeout=timeout,
        verify_tls=verify_tls,
        max_chars=max_chars,
        max_keywords=max_keywords,
    )
    resolved_ctx = explicit_ctx or _normalize_context(ref.get("context"))
    resolved_kws = explicit_kws or _normalize_keywords(ref.get("keywords"))

    if resolved_ctx or resolved_kws:
        with _ROOT_REF_LOCK:
            _ROOT_REF_CACHE[clean_root] = (resolved_ctx, list(resolved_kws))

    return resolved_ctx, resolved_kws


"""
Evaluates semantic similarity (context and keywords) of a candidate domain against its root domain.
Input:
- candidate (str): Candidate domain or subdomain being evaluated.
- root_domain (str): Reference root domain used for semantic comparison.
- engine (NlpEngine | None): Optional NLP engine instance for analyzing candidate content (default: None).
- online (bool): Whether live HTTP/HTTPS fetching is allowed when page content is not provided (default: False).
- timeout (float): Network timeout in seconds for HTTP requests (default: 6.0).
- verify_tls (bool): Whether to enforce TLS certificate verification during HTTP requests (default: False).
- root_context (str): Optional explicit context phrase for the root domain (default: "").
- root_keywords (list[str] | None): Optional explicit keyword list for the root domain (default: None).
- candidate_context (str | None): Optional precomputed context phrase for the candidate (default: None).
- candidate_keywords (list[str] | None): Optional precomputed keyword list for the candidate (default: None).
- candidate_text (str | None): Optional plain text content for the candidate (default: None).
- candidate_html (str | None): Optional raw HTML content for the candidate (default: None).
- preferred_url (str | None): Optional preferred URL to fetch for the candidate (default: None).
- max_chars (int): Maximum number of characters to extract and analyze (default: 4000).
- max_keywords (int): Maximum number of keywords to extract (default: 10).
- weight_base (float): Base scoring weight assigned to this control (default: DEFAULT_WEIGHT_BASE).
- crit_threshold (float): Score threshold at or above which the finding is marked critical (default: DEFAULT_CRIT_THRESHOLD).
- db_path (str | Path | None): Optional SQLite archive path for persisting extracted NLP fields (default: None).
- run_id (int | None): Optional run ID in the SQLite archive to update with extracted NLP data (default: None).
Output:
- CheckResult: Normalized check result containing status, semantic similarity score, weight, critical flag, and details.
"""
def run_nlp_check(
    candidate: str,
    root_domain: str,
    *,
    engine: NlpEngine | None = None,
    online: bool = False,
    timeout: float = 6.0,
    verify_tls: bool = False,
    root_context: str = "",
    root_keywords: list[str] | None = None,
    candidate_context: str | None = None,
    candidate_keywords: list[str] | None = None,
    candidate_text: str | None = None,
    candidate_html: str | None = None,
    preferred_url: str | None = None,
    max_chars: int = 4000,
    max_keywords: int = 10,
    weight_base: float = DEFAULT_WEIGHT_BASE,
    crit_threshold: float = DEFAULT_CRIT_THRESHOLD,
    db_path: str | Path | None = None,
    run_id: int | None = None,
) -> CheckResult:
    resolved_root_ctx, root_kw_list = _resolve_root_reference(
        root_domain,
        engine=engine,
        root_context=root_context,
        root_keywords=root_keywords,
        online=online,
        timeout=timeout,
        verify_tls=verify_tls,
        max_chars=max_chars,
        max_keywords=max_keywords,
    )

    extracted_chars = 0
    content_source = "precomputed"
    fetch_error: str | None = None

    pre_ctx = _normalize_context(candidate_context)
    pre_kws = _normalize_keywords(candidate_keywords)

    if pre_ctx or pre_kws:
        cand_ctx = pre_ctx
        cand_kws = pre_kws
    elif engine is not None:
        html_to_use = candidate_html
        if not (html_to_use and html_to_use.strip()) and not (
            candidate_text and candidate_text.strip()
        ):
            if online:
                html_to_use, fetch_error = _fetch_page_html(
                    candidate,
                    preferred_url=preferred_url,
                    timeout=timeout,
                    verify_tls=verify_tls,
                )
                if not html_to_use and _is_blocked_or_error_status(fetch_error):
                    return CheckResult(
                        control=CONTROL_NAME,
                        status="skipped",
                        score=None,
                        weight=0.0,
                        weight_base=weight_base,
                        critical=False,
                        crit_threshold=crit_threshold,
                        details={
                            "root_domain": root_domain,
                            "candidate": candidate,
                            "content_source": "http_error",
                            "extracted_chars": 0,
                            "fetch_error": fetch_error,
                            "reason": "candidate_unreachable_or_blocked",
                        },
                    )

        try:
            cand_ctx, cand_kws, extracted_chars, content_source = (
                _extract_candidate_analysis(
                    engine,
                    candidate_text=candidate_text,
                    candidate_html=html_to_use,
                    max_chars=max_chars,
                    max_keywords=max_keywords,
                )
            )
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
                    "root_domain": root_domain,
                    "candidate": candidate,
                    "error": f"{type(exc).__name__}: {exc}",
                },
            )
    else:
        return CheckResult(
            control=CONTROL_NAME,
            status="skipped",
            score=None,
            weight=0.0,
            weight_base=weight_base,
            critical=False,
            crit_threshold=crit_threshold,
            details={
                "root_domain": root_domain,
                "candidate": candidate,
                "reason": "no_nlp_engine_or_precomputed_features",
            },
        )

    if not cand_ctx and not cand_kws:
        if content_source in {"none", "html_empty"}:
            return CheckResult(
                control=CONTROL_NAME,
                status="skipped",
                score=None,
                weight=0.0,
                weight_base=weight_base,
                critical=False,
                crit_threshold=crit_threshold,
                details={
                    "root_domain": root_domain,
                    "candidate": candidate,
                    "content_source": content_source,
                    "extracted_chars": extracted_chars,
                    "fetch_error": fetch_error,
                    "reason": "no_extractable_page_content",
                },
            )
        return CheckResult(
            control=CONTROL_NAME,
            status="degraded",
            score=0.0,
            weight=round(weight_base * 0.25, 4),
            weight_base=weight_base,
            critical=False,
            crit_threshold=crit_threshold,
            details={
                "root_domain": root_domain,
                "candidate": candidate,
                "content_source": content_source,
                "extracted_chars": extracted_chars,
                "fetch_error": fetch_error,
                "reason": "empty_context_and_keywords",
            },
        )

    has_root_ctx = bool(resolved_root_ctx.strip())
    has_root_kw = bool(root_kw_list)

    ctx_sim = (
        compute_context_similarity(resolved_root_ctx, cand_ctx) if has_root_ctx else 0.0
    )
    kw_sim, matched_keywords = (
        compute_keyword_similarity(root_kw_list, cand_kws) if has_root_kw else (0.0, [])
    )

    if not has_root_ctx and not has_root_kw:
        combined_score = 0.0
        effective_weight = round(weight_base * 0.5, 4)
        status = "degraded"
        reason = "missing_root_reference"
    elif has_root_ctx and has_root_kw:
        combined_score = round(_clamp01((0.55 * ctx_sim) + (0.45 * kw_sim)), 4)
        effective_weight = round(weight_base, 4)
        status = "ok"
        reason = "full_context_and_keyword_comparison"
    elif has_root_ctx:
        combined_score = ctx_sim
        effective_weight = round(weight_base * 0.75, 4)
        status = "degraded"
        reason = "context_only_reference"
    else:
        combined_score = kw_sim
        effective_weight = round(weight_base * 0.75, 4)
        status = "degraded"
        reason = "keywords_only_reference"

    if db_path is not None and run_id is not None:
        try:
            update_run_nlp(
                db_path,
                run_id,
                context=cand_ctx or None,
                keywords=cand_kws,
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("Failed to persist NLP fields for run_id=%s: %s", run_id, exc)

    is_critical = combined_score >= crit_threshold
    return CheckResult(
        control=CONTROL_NAME,
        status=status,
        score=combined_score,
        weight=effective_weight,
        weight_base=weight_base,
        critical=is_critical,
        crit_threshold=crit_threshold,
        details={
            "root_domain": root_domain,
            "candidate": candidate,
            "reason": reason,
            "content_source": content_source,
            "extracted_chars": extracted_chars,
            "fetch_error": fetch_error,
            "root_context": resolved_root_ctx,
            "candidate_context": cand_ctx,
            "context_similarity": ctx_sim,
            "root_keywords": root_kw_list,
            "candidate_keywords": cand_kws,
            "matched_keywords": matched_keywords,
            "keyword_similarity": kw_sim,
        },
    )


@dataclass
class NlpCheckTask:
    """Callable check task wrapper for parallel worker execution."""

    engine: NlpEngine | None = None
    online: bool = False
    timeout: float = 6.0
    verify_tls: bool = False
    root_context: str = ""
    root_keywords: list[str] = field(default_factory=list)
    max_chars: int = 4000
    max_keywords: int = 10
    weight_base: float = DEFAULT_WEIGHT_BASE
    crit_threshold: float = DEFAULT_CRIT_THRESHOLD
    db_path: str | Path | None = None

    """
    Pre-extracts and caches root domain context and keywords before scanning candidate variants.
    Input:
    - root_domain (str): Target root domain name to extract reference features for.
    Output:
    - tuple[str, list[str]]: Tuple containing (resolved root context, resolved root keywords).
    """
    def prepare_root(self, root_domain: str) -> tuple[str, list[str]]:
        ctx, kws = _resolve_root_reference(
            root_domain,
            engine=self.engine,
            root_context=self.root_context,
            root_keywords=self.root_keywords,
            online=self.online,
            timeout=self.timeout,
            verify_tls=self.verify_tls,
            max_chars=self.max_chars,
            max_keywords=self.max_keywords,
        )
        if ctx and not self.root_context:
            self.root_context = ctx
        if kws and not self.root_keywords:
            self.root_keywords = list(kws)
        return ctx, kws

    """
    Executes the NLP semantic similarity check on a single 'runs' entry dictionary.
    Input:
    - entry (dict[str, Any]): Run entry dictionary containing candidate, target, and optional page content fields.
    Output:
    - CheckResult: Normalized NLP similarity check result for the entry.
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
        preferred_url = _first_non_empty_str(entry, ("final_url", "url"))
        page_html = _first_non_empty_str(
            entry,
            ("page_html", "html", "raw_html", "body_html"),
        )
        page_text = _first_non_empty_str(
            entry,
            ("page_text", "body_text", "extracted_text", "content", "text"),
        )

        return run_nlp_check(
            candidate=candidate,
            root_domain=root_domain,
            engine=self.engine,
            online=entry_online,
            timeout=self.timeout,
            verify_tls=self.verify_tls,
            root_context=self.root_context,
            root_keywords=self.root_keywords,
            candidate_context=entry.get("nlp_context"),
            candidate_keywords=entry.get("nlp_keywords"),
            candidate_text=page_text,
            candidate_html=page_html,
            preferred_url=preferred_url,
            max_chars=self.max_chars,
            max_keywords=self.max_keywords,
            weight_base=self.weight_base,
            crit_threshold=self.crit_threshold,
            db_path=self.db_path,
            run_id=int(run_id) if run_id is not None else None,
        )