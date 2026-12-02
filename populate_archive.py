"""Library module to populate an initialized SQLite archive with homomorph domains."""

from collections import defaultdict
from difflib import SequenceMatcher
import json
import logging
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

import dnstwist

from init_archive import add_runs

logger = logging.getLogger(__name__)

API_ENDPOINTS: dict[str, str] = {
    "domain_to_hexadecimal_url": "https://dnstwister.report/api/to_hex/{domain}",
    "domain_fuzzer_url": "https://dnstwister.report/api/fuzz/{domain_as_hexadecimal}",
}

DEFAULT_HEADERS: dict[str, str] = {
    "Accept": "application/json",
    "User-Agent": "Mozilla/5.0 (compatible; HomoglyphAnalyzer/1.0)",
}

# Standard dnstwist fuzzers (includes 'subdomain' for dotted forms like g.oogle.com).
ALL_DNSTWIST_FUZZERS: list[str] = [
    "addition",
    "bitsquatting",
    "cyrillic",
    "homoglyph",
    "hyphenation",
    "insertion",
    "omission",
    "repetition",
    "replacement",
    "subdomain",
    "transposition",
    "vowel-swap",
]


"""
Normalizes a domain or subdomain name to lowercase without leading wildcard prefixes or trailing dots.
Input:
- domain (str): Raw domain or subdomain string to normalize.
Output:
- str: Cleaned and normalized domain string.
"""
def _clean_domain(domain: str) -> str:
    cleaned = domain.strip().lower().rstrip(".")
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    return cleaned


"""
Extracts a canonical base or registrable-style domain key used for aggregating variants.
Input:
- domain (str): Domain or subdomain string to extract a grouping key from.
Output:
- str: Canonical base domain key.
"""
def _base_domain_key(domain: str) -> str:
    cleaned = _clean_domain(domain)
    labels = [lbl for lbl in cleaned.split(".") if lbl]
    if len(labels) <= 2:
        return cleaned
    if len(labels[-2]) == 1 and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


"""
Computes a normalized string similarity score between two domain strings in the range [0.0, 1.0].
Input:
- source (str): Reference domain string.
- candidate (str): Candidate domain string to compare against the source.
Output:
- float: Similarity ratio rounded to 4 decimal places.
"""
def _similarity_score(source: str, candidate: str) -> float:
    if source == candidate:
        return 1.0
    return round(SequenceMatcher(None, source, candidate).ratio(), 4)


"""
Checks whether a domain uses Internationalized Domain Name (IDN) Unicode characters or Punycode labels.
Input:
- domain (str): Domain string to inspect.
Output:
- int: 1 if the domain is an IDN or contains 'xn--' labels, otherwise 0.
"""
def _is_idn(domain: str) -> int:
    if any(label.startswith("xn--") for label in domain.split(".")):
        return 1
    try:
        domain.encode("ascii")
        return 0
    except UnicodeEncodeError:
        return 1


"""
Converts a domain string into its IDNA ASCII/Punycode representation if valid.
Input:
- domain (str): Domain string to encode.
Output:
- str | None: ASCII/Punycode domain string, or None if IDNA encoding fails.
"""
def _to_ascii_punycode(domain: str) -> str | None:
    try:
        return domain.encode("idna").decode("ascii")
    except UnicodeError:
        return None


"""
Evaluates whether a candidate domain is distinct and satisfies similarity and IDN filtering criteria.
Input:
- target (str): Normalized target domain string.
- candidate (str): Normalized candidate domain string to evaluate.
- similarity (float): Computed string similarity score between target and candidate.
- seen (set[str]): Set of already accepted candidate domains used to prevent duplicates.
- min_similarity (float | None): Optional minimum similarity threshold required for inclusion.
- include_idn (bool): Whether IDN/Punycode candidates are allowed.
Output:
- bool: True if the candidate passes all filters and has not been seen yet, False otherwise.
"""
def _keep_candidate(
    target: str,
    candidate: str,
    similarity: float,
    seen: set[str],
    *,
    min_similarity: float | None,
    include_idn: bool,
) -> bool:
    if not candidate or candidate == target or candidate in seen:
        return False
    if not include_idn and _is_idn(candidate):
        return False
    if min_similarity is not None and similarity < min_similarity:
        return False
    return True


"""
Fetches and parses a JSON payload from an HTTP/HTTPS endpoint, returning None on network or decoding failure.
Input:
- url (str): Endpoint URL to request.
- timeout (float): Network request timeout in seconds (default: 10.0).
Output:
- Any: Decoded JSON object or value, or None if the request fails.
"""
def _fetch_json(url: str, *, timeout: float = 10.0) -> Any:
    req = Request(url, headers=DEFAULT_HEADERS)
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw)
    except (HTTPError, URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
        logger.warning("HTTP JSON fetch failed for %s: %s", url, exc)
        return None


"""
Resolves the hexadecimal encoding of a domain via the dnstwister API, falling back to local UTF-8 hex encoding.
Input:
- domain (str): Domain name to encode as hexadecimal.
- timeout (float): Network request timeout in seconds for the API call (default: 10.0).
Output:
- str | None: Hexadecimal string representation of the domain, or None if encoding fails.
"""
def _domain_to_hex(domain: str, *, timeout: float = 10.0) -> str | None:
    target = _clean_domain(domain)
    url = API_ENDPOINTS["domain_to_hexadecimal_url"].format(domain=quote(target))
    payload = _fetch_json(url, timeout=timeout)

    if isinstance(payload, dict):
        for key in ("domain_as_hexadecimal", "hex", "domain_hex", "value"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    elif isinstance(payload, str) and payload.strip():
        return payload.strip()

    try:
        return target.encode("utf-8").hex()
    except UnicodeEncodeError:
        return None


"""
Generates lookalike and homomorph domain permutations locally using dnstwist.
Input:
- domain (str): Root domain name to generate variants for.
- fuzzers (list[str] | None): Optional list of dnstwist fuzzer names to enable (default: None, uses ALL_DNSTWIST_FUZZERS).
- min_similarity (float | None): Optional minimum similarity score filter (default: None).
- include_idn (bool): Whether to include IDN/Punycode candidate domains (default: True).
Output:
- list[dict[str, Any]]: List of candidate dictionaries with 'candidate', 'technique', and 'similarity', sorted by descending similarity.
"""
def _homomorphs_local(
    domain: str,
    *,
    fuzzers: list[str] | None = None,
    min_similarity: float | None = None,
    include_idn: bool = True,
) -> list[dict[str, Any]]:
    target = _clean_domain(domain)
    if not target:
        return []
    active_fuzzers = fuzzers if fuzzers is not None else ALL_DNSTWIST_FUZZERS

    try:
        fuzzer = dnstwist.Fuzzer(target)
        if active_fuzzers:
            fuzzer.generate(fuzzers=active_fuzzers)
        else:
            fuzzer.generate()
    except Exception as exc:  # noqa: BLE001
        logger.warning("dnstwist generation failed for %s: %s", target, exc)
        return []

    raw_domains = getattr(fuzzer, "domains", [])
    results: list[dict[str, Any]] = []
    seen: set[str] = set()

    for item in raw_domains:
        if isinstance(item, dict):
            raw_cand = item.get("domain") or item.get("domain-name") or ""
            raw_tech = item.get("fuzzer") or "variant"
        else:
            raw_cand = getattr(item, "domain", "") or getattr(item, "domain-name", "")
            raw_tech = getattr(item, "fuzzer", "variant")

        candidate = _clean_domain(str(raw_cand))
        sim = _similarity_score(target, candidate) if candidate else 0.0
        if not _keep_candidate(
            target,
            candidate,
            sim,
            seen,
            min_similarity=min_similarity,
            include_idn=include_idn,
        ):
            continue

        seen.add(candidate)
        results.append(
            {
                "candidate": candidate,
                "technique": str(raw_tech or "variant"),
                "similarity": sim,
            }
        )

    results.sort(key=lambda r: r["similarity"], reverse=True)
    return results


"""
Fetches lookalike and homomorph domain variants from the remote dnstwister.report hex fuzz API.
Input:
- domain (str): Root domain name to query variants for.
- min_similarity (float | None): Optional minimum similarity score filter (default: None).
- include_idn (bool): Whether to include IDN/Punycode candidate domains (default: True).
- timeout (float): Network request timeout in seconds (default: 10.0).
Output:
- list[dict[str, Any]]: List of candidate dictionaries with 'candidate', 'technique', and 'similarity', sorted by descending similarity.
"""
def _homomorphs_online(
    domain: str,
    *,
    min_similarity: float | None = None,
    include_idn: bool = True,
    timeout: float = 10.0,
) -> list[dict[str, Any]]:
    target = _clean_domain(domain)
    domain_hex = _domain_to_hex(target, timeout=timeout)
    if not domain_hex:
        return []

    url = API_ENDPOINTS["domain_fuzzer_url"].format(
        domain_as_hexadecimal=quote(domain_hex)
    )
    payload = _fetch_json(url, timeout=timeout)
    if not payload:
        return []

    raw_items: list[Any]
    if isinstance(payload, list):
        raw_items = payload
    elif isinstance(payload, dict):
        for key in ("fuzzy_domains", "results", "domains", "candidates"):
            if isinstance(payload.get(key), list):
                raw_items = payload[key]
                break
        else:
            raw_items = []
    else:
        raw_items = []

    results: list[dict[str, Any]] = []
    seen: set[str] = set()

    for entry in raw_items:
        if isinstance(entry, str):
            candidate = _clean_domain(entry)
            meta: dict[str, Any] = {}
        elif isinstance(entry, dict):
            candidate = _clean_domain(
                str(
                    entry.get("domain")
                    or entry.get("domain-name")
                    or entry.get("candidate")
                    or ""
                )
            )
            meta = entry
        else:
            continue

        sim = _similarity_score(target, candidate) if candidate else 0.0
        if not _keep_candidate(
            target,
            candidate,
            sim,
            seen,
            min_similarity=min_similarity,
            include_idn=include_idn,
        ):
            continue

        seen.add(candidate)
        results.append(
            {
                "candidate": candidate,
                "technique": str(
                    meta.get("fuzzer") or meta.get("technique") or "dnstwister_fuzz"
                ),
                "similarity": sim,
            }
        )

    results.sort(key=lambda r: r["similarity"], reverse=True)
    return results


"""
Fetches homomorph and lookalike domain candidates either locally (offline) or via the dnstwister API (online).
Input:
- domain (str): Root domain name to generate or fetch variants for.
- online (bool): If True, queries the remote dnstwister API; otherwise generates locally via dnstwist (default: False).
- fuzzers (list[str] | None): Optional list of dnstwist fuzzer names used in offline mode (default: None).
- min_similarity (float | None): Optional minimum similarity score filter (default: None).
- include_idn (bool): Whether to include IDN/Punycode candidate domains (default: True).
- timeout (float): Network request timeout in seconds used in online mode (default: 10.0).
Output:
- list[dict[str, Any]]: List of candidate dictionaries sorted by descending similarity.
"""
def fetch_homomorphs(
    domain: str,
    *,
    online: bool = False,
    fuzzers: list[str] | None = None,
    min_similarity: float | None = None,
    include_idn: bool = True,
    timeout: float = 10.0,
) -> list[dict[str, Any]]:
    if online:
        return _homomorphs_online(
            domain,
            min_similarity=min_similarity,
            include_idn=include_idn,
            timeout=timeout,
        )
    return _homomorphs_local(
        domain,
        fuzzers=fuzzers,
        min_similarity=min_similarity,
        include_idn=include_idn,
    )


"""
Computes an initial numeric risk score and risk classification label from a string similarity score.
Input:
- similarity (float): Normalized string similarity score in [0.0, 1.0].
Output:
- tuple[float, str]: Tuple containing (rounded numeric risk score, risk class 'high', 'medium', or 'low').
"""
def _risk_fields(similarity: float) -> tuple[float, str]:
    risk = round(similarity, 4)
    if risk >= 0.8:
        risk_class = "high"
    elif risk >= 0.5:
        risk_class = "medium"
    else:
        risk_class = "low"
    return risk, risk_class


"""
Generates aggregated variant domains for a root domain and persists them into the SQLite archive.
Input:
- db_path (str | Path): Path to the initialized SQLite archive file.
- root_domain (str): Target root domain name used to generate homomorph variants.
- mode (str): Variant enumeration mode, either 'offline' or 'online' (default: 'offline').
- fuzzers (list[str] | None): Optional list of dnstwist fuzzer names for offline generation (default: None).
- passive_variant_subdomains (bool): Compatibility parameter for passive variant subdomain enumeration (default: False).
- passive_subdomains_min_similarity (float): Compatibility similarity threshold for passive subdomains (default: 0.0).
- min_similarity (float | None): Optional minimum string similarity threshold for candidate variants (default: None).
- include_idn (bool): Whether to include IDN/Punycode candidate domains (default: True).
- timeout (float): Network request timeout in seconds for online enumeration (default: 10.0).
- deduplicate (bool): Whether to skip inserting duplicate run rows into the archive (default: True).
Output:
- Path: Path to the populated SQLite archive file.
"""
def populate_domain_archive(
    db_path: str | Path,
    root_domain: str,
    *,
    mode: str = "offline",
    fuzzers: list[str] | None = None,
    passive_variant_subdomains: bool = False,
    passive_subdomains_min_similarity: float = 0.0,
    min_similarity: float | None = None,
    include_idn: bool = True,
    timeout: float = 10.0,
    deduplicate: bool = True,
) -> Path:
    _ = (passive_variant_subdomains, passive_subdomains_min_similarity)
    normalized_mode = mode.strip().lower()
    if normalized_mode not in {"offline", "online"}:
        raise ValueError(f"Unsupported mode: {mode!r}. Expected 'offline' or 'online'.")

    target_db = Path(db_path)
    clean_root = _clean_domain(root_domain)
    online = normalized_mode == "online"

    aggregated_variants: dict[str, dict[str, Any]] = {}
    variant_sources: dict[str, list[str]] = defaultdict(list)

    variants = fetch_homomorphs(
        clean_root,
        online=online,
        fuzzers=fuzzers,
        min_similarity=min_similarity,
        include_idn=include_idn,
        timeout=timeout,
    )
    for item in variants:
        candidate = item["candidate"]
        similarity = float(item["similarity"])
        technique = str(item["technique"])
        group_key = _base_domain_key(candidate)

        if clean_root not in variant_sources[group_key]:
            variant_sources[group_key].append(clean_root)

        existing = aggregated_variants.get(group_key)
        if existing is None or similarity > existing["similarity"]:
            aggregated_variants[group_key] = {
                "candidate": candidate,
                "group_key": group_key,
                "source_target": clean_root,
                "technique": technique,
                "similarity": similarity,
            }

    rows_to_insert: list[dict[str, Any]] = []

    for group_key in sorted(aggregated_variants.keys()):
        variant_info = aggregated_variants[group_key]
        candidate = variant_info["candidate"]
        similarity = variant_info["similarity"]
        technique = variant_info["technique"]
        source_target = variant_info["source_target"]
        sources_list = variant_sources[group_key]
        risk, risk_class = _risk_fields(similarity)
        cluster_name = f"variant_group:{group_key}"

        rows_to_insert.append(
            {
                "root_domain": clean_root,
                "target": source_target,
                "candidate": candidate,
                "technique": technique,
                "variant_kind": "variant",
                "parent_candidate": group_key,
                "similarity": similarity,
                "risk": risk,
                "risk_class": risk_class,
                "notes": [
                    f"mode={normalized_mode}",
                    f"root={clean_root}",
                    f"group={group_key}",
                    f"sources={','.join(sources_list)}",
                    "kind=variant",
                ],
                "ascii_form": _to_ascii_punycode(candidate),
                "is_idn": _is_idn(candidate),
                "cluster": cluster_name,
                "label": "homomorph",
                "source_mode": normalized_mode,
            }
        )

    if rows_to_insert:
        add_runs(target_db, rows_to_insert, deduplicate=deduplicate)

    return target_db