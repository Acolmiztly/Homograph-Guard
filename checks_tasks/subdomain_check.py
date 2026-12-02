"""Structural and hierarchical subdomain/split-domain check for risk scoring."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from difflib import SequenceMatcher
import math
import secrets
import socket
from typing import Any

from score_calculator import CheckResult

CONTROL_NAME = "subdomain_check"
DEFAULT_WEIGHT_BASE = 1.0
DEFAULT_CRIT_THRESHOLD = 0.85

COMMON_SUBDOMAINS: tuple[str, ...] = (
    "www",
    "mail",
    "webmail",
    "smtp",
    "imap",
    "pop",
    "ftp",
    "cpanel",
    "admin",
    "portal",
    "login",
    "auth",
    "sso",
    "account",
    "accounts",
    "app",
    "api",
    "dev",
    "staging",
    "test",
    "beta",
    "demo",
    "shop",
    "store",
    "pay",
    "billing",
    "support",
    "help",
    "docs",
    "blog",
    "news",
    "cdn",
    "static",
    "assets",
    "media",
    "img",
    "vpn",
    "remote",
    "intranet",
    "status",
)

SENSITIVE_SUBDOMAIN_PREFIXES: frozenset[str] = frozenset(
    {"login", "auth", "sso", "account", "accounts", "admin", "portal", "pay", "billing", "webmail", "vpn"}
)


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
Normalizes a domain or subdomain name to lowercase without schemes, paths, wildcard prefixes, or trailing dots.
Input:
- host (str): Raw domain, subdomain, or URL string to normalize.
Output:
- str: Cleaned and normalized domain or subdomain string.
"""
def _clean_host(host: str) -> str:
    cleaned = host.strip().lower().rstrip(".")
    if cleaned.startswith(("http://", "https://")):
        cleaned = cleaned.split("://", 1)[1].split("/", 1)[0]
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    return cleaned


"""
Resolves sorted unique A and AAAA IP addresses for a host using the system resolver.
Input:
- host (str): Hostname to resolve via DNS.
Output:
- list[str]: Sorted list of unique IPv4 and IPv6 address strings, or an empty list on failure.
"""
def _resolve_ips(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return sorted({info[4][0] for info in infos if info[4]})


"""
Resolves a random nonexistent subdomain probe to detect wildcard DNS IP addresses for a domain.
Input:
- domain (str): Target domain name to test for wildcard DNS responses.
Output:
- set[str]: Set of IP addresses returned by wildcard DNS records, if any.
"""
def _detect_wildcard_ips(domain: str) -> set[str]:
    probe = f"nonexistent-{secrets.token_hex(6)}.{domain}"
    return set(_resolve_ips(probe))


"""
Enumerates active subdomains from a wordlist concurrently and filters out wildcard DNS responses.
Input:
- domain (str): Base domain name under which subdomains are enumerated.
- wordlist (tuple[str, ...] | list[str]): Collection of subdomain prefixes to test (default: COMMON_SUBDOMAINS).
- max_workers (int): Maximum number of concurrent DNS worker threads (default: 16).
- filter_wildcards (bool): Whether to exclude subdomains matching detected wildcard DNS IPs (default: True).
Output:
- dict[str, list[str]]: Sorted mapping of active subdomain names to their resolved IP address lists.
"""
def enumerate_subdomains(
    domain: str,
    *,
    wordlist: tuple[str, ...] | list[str] = COMMON_SUBDOMAINS,
    max_workers: int = 16,
    filter_wildcards: bool = True,
) -> dict[str, list[str]]:
    clean_domain = _clean_host(domain)
    if not clean_domain:
        return {}

    wildcard_ips = _detect_wildcard_ips(clean_domain) if filter_wildcards else set()
    candidates = [f"{word.strip().lower()}.{clean_domain}" for word in wordlist if word.strip()]

    found: dict[str, list[str]] = {}
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(_resolve_ips, host): host for host in candidates}
        for future in as_completed(futures):
            host = futures[future]
            ips = future.result()
            if not ips:
                continue
            if wildcard_ips and set(ips).issubset(wildcard_ips):
                continue
            found[host] = ips

    return dict(sorted(found.items()))


"""
Checks whether a DNS label uses Punycode (xn--) or contains non-ASCII Unicode characters.
Input:
- label (str): Single DNS label to inspect.
Output:
- bool: True if the label is Punycode or non-ASCII, False otherwise.
"""
def _is_idn_label(label: str) -> bool:
    if label.startswith("xn--"):
        return True
    try:
        label.encode("ascii")
        return False
    except UnicodeEncodeError:
        return True


"""
Detects split-label subdomain patterns containing single-character non-TLD labels (e.g., 'g.oogle.com').
Input:
- labels (list[str]): Ordered list of DNS labels comprising the hostname.
Output:
- bool: True if a single-character non-TLD label is present in a multi-level hostname, False otherwise.
"""
def _detect_split_subdomain_pattern(labels: list[str]) -> bool:
    if len(labels) < 3:
        return False
    return any(len(lbl) == 1 for lbl in labels[:-1])


"""
Computes average best string similarity between non-TLD candidate labels and root domain labels.
Input:
- labels (list[str]): Ordered list of DNS labels for the candidate domain.
- root_labels (list[str]): Ordered list of DNS labels for the reference root domain.
Output:
- float: Average maximum SequenceMatcher similarity ratio in [0.0, 1.0] rounded to 4 decimal places.
"""
def _label_similarity_to_root_parts(labels: list[str], root_labels: list[str]) -> float:
    if not labels or not root_labels:
        return 0.0

    cand_parts = labels[:-1] if len(labels) > 1 else labels
    root_parts = root_labels[:-1] if len(root_labels) > 1 else root_labels
    if not cand_parts or not root_parts:
        return 0.0

    best_scores: list[float] = []
    for c_lbl in cand_parts:
        best = max(SequenceMatcher(None, c_lbl, r_lbl).ratio() for r_lbl in root_parts)
        best_scores.append(best)

    return round(_clamp01(sum(best_scores) / len(best_scores)), 4)


"""
Extracts structural, lexical, and hierarchical features for a candidate domain or subdomain against a root domain.
Input:
- candidate (str): Candidate domain or subdomain to analyze.
- root_domain (str): Reference root domain used for hierarchical and lexical comparison (default: "").
- variant_kind (str | None): Optional variant classification label (default: None).
- parent_candidate (str | None): Optional parent candidate domain for passive subdomain lineage checks (default: None).
- technique (str | None): Optional generation or discovery technique identifier (default: None).
Output:
- dict[str, Any]: Dictionary of extracted structural, depth, IDN, split-pattern, and similarity features.
"""
def analyze_subdomain_structure(
    candidate: str,
    root_domain: str = "",
    *,
    variant_kind: str | None = None,
    parent_candidate: str | None = None,
    technique: str | None = None,
) -> dict[str, Any]:
    cand = _clean_host(candidate)
    root = _clean_host(root_domain)

    labels = [lbl for lbl in cand.split(".") if lbl]
    root_labels = [lbl for lbl in root.split(".") if lbl]

    depth = len(labels)
    root_depth = len(root_labels)
    sub_labels = labels[:-2] if depth > 2 else []
    has_subdomain = depth > 2
    has_split_pattern = _detect_split_subdomain_pattern(labels)
    idn_labels = [lbl for lbl in labels if _is_idn_label(lbl)]
    hyphen_labels = [lbl for lbl in labels[:-1] if "-" in lbl] if depth > 1 else []
    avg_label_len = round(sum(len(lbl) for lbl in labels) / depth, 2) if depth else 0.0
    max_label_len = max((len(lbl) for lbl in labels), default=0)

    is_same_as_root = bool(cand and root and cand == root)
    is_descendant_of_root = bool(cand and root and cand.endswith(f".{root}"))
    is_descendant_of_parent = bool(
        cand
        and parent_candidate
        and _clean_host(parent_candidate) != cand
        and cand.endswith(f".{_clean_host(parent_candidate)}")
    )
    is_passive_sub = (
        (variant_kind or "").strip().lower() == "passive_subdomain"
        or (technique or "").strip().lower().endswith(":passive_subdomain")
    )

    label_sim = _label_similarity_to_root_parts(labels, root_labels)

    return {
        "candidate": cand,
        "root_domain": root,
        "parent_candidate": _clean_host(parent_candidate) if parent_candidate else None,
        "variant_kind": variant_kind or ("passive_subdomain" if is_passive_sub else "variant"),
        "technique": technique,
        "labels": labels,
        "depth": depth,
        "root_depth": root_depth,
        "depth_delta": depth - root_depth if root_depth else 0,
        "sub_labels": sub_labels,
        "has_subdomain": has_subdomain,
        "has_split_pattern": has_split_pattern,
        "idn_labels": idn_labels,
        "has_idn_label": len(idn_labels) > 0,
        "hyphen_labels": hyphen_labels,
        "avg_label_len": avg_label_len,
        "max_label_len": max_label_len,
        "is_same_as_root": is_same_as_root,
        "is_descendant_of_root": is_descendant_of_root,
        "is_descendant_of_parent": is_descendant_of_parent,
        "is_passive_subdomain": is_passive_sub,
        "label_similarity_to_root": label_sim,
    }


"""
Computes a structural subdomain risk score in [0.0, 1.0] and lists triggered risk factors.
Input:
- features (dict[str, Any]): Structural feature dictionary returned by analyze_subdomain_structure().
- enumerated_subdomains (dict[str, list[str]] | None): Optional mapping of active enumerated subdomains to IPs (default: None).
Output:
- tuple[float, list[str]]: Tuple containing (clamped risk score, list of triggered factor strings).
"""
def _score_subdomain_profile(
    features: dict[str, Any],
    enumerated_subdomains: dict[str, list[str]] | None = None,
) -> tuple[float, list[str]]:
    score = 0.0
    factors: list[str] = []

    if features.get("is_same_as_root"):
        factors.append("root_domain_baseline")
        return 0.0, factors

    if features.get("has_split_pattern"):
        score += 0.35
        factors.append("split_label_pattern_detected")

    if features.get("has_idn_label"):
        score += 0.25
        factors.append("idn_or_punycode_label")

    label_sim = float(features.get("label_similarity_to_root") or 0.0)
    if label_sim >= 0.75:
        score += 0.20
        factors.append("high_label_similarity_to_root")
    elif label_sim >= 0.50:
        score += 0.10
        factors.append("moderate_label_similarity_to_root")

    depth_delta = int(features.get("depth_delta") or 0)
    if depth_delta >= 2:
        score += 0.10
        factors.append(f"deep_label_nesting_+{depth_delta}")
    elif depth_delta == 1 and features.get("has_subdomain"):
        score += 0.05
        factors.append("extra_subdomain_label")

    if features.get("hyphen_labels"):
        score += 0.05
        factors.append("hyphenated_label")

    if features.get("is_passive_subdomain") and features.get("is_descendant_of_parent"):
        score += 0.05
        factors.append("observed_passive_child_of_variant")

    if enumerated_subdomains:
        prefixes = {sub.split(".", 1)[0] for sub in enumerated_subdomains}
        sensitive_hits = sorted(prefixes & SENSITIVE_SUBDOMAIN_PREFIXES)
        if sensitive_hits:
            score += 0.15
            factors.append(f"active_sensitive_subdomains:{','.join(sensitive_hits)}")
        else:
            score += 0.05
            factors.append(f"active_common_subdomains:{len(enumerated_subdomains)}")

    return round(_clamp01(score), 4), factors


"""
Evaluates subdomain and split-domain structural anomalies and optional wordlist enumeration for risk scoring.
Input:
- candidate (str): Candidate domain or subdomain to evaluate.
- root_domain (str): Reference root domain used as structural baseline (default: "").
- variant_kind (str | None): Optional variant kind classification (default: None).
- parent_candidate (str | None): Optional parent candidate domain (default: None).
- technique (str | None): Optional generation or discovery technique label (default: None).
- enumerate_wordlist (bool): Whether to perform active DNS wordlist subdomain enumeration (default: True).
- wordlist (tuple[str, ...] | list[str]): Subdomain prefixes used during active enumeration (default: COMMON_SUBDOMAINS).
- enum_max_workers (int): Maximum worker threads for wordlist enumeration (default: 16).
- filter_wildcards (bool): Whether to filter wildcard DNS resolutions during enumeration (default: True).
- weight_base (float): Base scoring weight assigned to this control (default: DEFAULT_WEIGHT_BASE).
- crit_threshold (float): Score threshold at or above which the finding is marked critical (default: DEFAULT_CRIT_THRESHOLD).
Output:
- CheckResult: Normalized check result containing status, structural risk score, weight, critical flag, and details.
"""
def run_subdomain_check(
    candidate: str,
    root_domain: str = "",
    *,
    variant_kind: str | None = None,
    parent_candidate: str | None = None,
    technique: str | None = None,
    enumerate_wordlist: bool = True,
    wordlist: tuple[str, ...] | list[str] = COMMON_SUBDOMAINS,
    enum_max_workers: int = 16,
    filter_wildcards: bool = True,
    weight_base: float = DEFAULT_WEIGHT_BASE,
    crit_threshold: float = DEFAULT_CRIT_THRESHOLD,
) -> CheckResult:
    cand = _clean_host(candidate)
    if not cand:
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
                "root_domain": _clean_host(root_domain),
                "reason": "empty_or_invalid_candidate",
            },
        )

    features = analyze_subdomain_structure(
        cand,
        root_domain,
        variant_kind=variant_kind,
        parent_candidate=parent_candidate,
        technique=technique,
    )

    enumerated: dict[str, list[str]] = {}
    if enumerate_wordlist:
        enumerated = enumerate_subdomains(
            cand,
            wordlist=wordlist,
            max_workers=enum_max_workers,
            filter_wildcards=filter_wildcards,
        )

    risk_score, factors = _score_subdomain_profile(features, enumerated or None)
    effective_weight = round(weight_base, 4)
    is_critical = risk_score >= crit_threshold

    details: dict[str, Any] = {
        "factors": factors,
        "features": features,
    }
    if enumerate_wordlist:
        details["enumeration"] = {
            "enabled": True,
            "wordlist_size": len(wordlist),
            "found_count": len(enumerated),
            "subdomains": enumerated,
        }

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
class SubdomainCheckTask:
    """Callable subdomain structure check task for parallel worker threads."""

    weight_base: float = DEFAULT_WEIGHT_BASE
    crit_threshold: float = DEFAULT_CRIT_THRESHOLD
    enumerate_wordlist: bool = True
    wordlist: tuple[str, ...] | list[str] = COMMON_SUBDOMAINS
    enum_max_workers: int = 16
    filter_wildcards: bool = True

    """
    Executes the subdomain structural check on a single 'runs' entry dictionary.
    Input:
    - entry (dict[str, Any]): Run entry dictionary containing candidate, target, and optional lineage metadata.
    Output:
    - CheckResult: Normalized subdomain check result for the entry.
    """
    def __call__(self, entry: dict[str, Any]) -> CheckResult:
        candidate = str(entry.get("candidate") or "")
        root_domain = str(entry.get("root_domain") or entry.get("target") or "")
        return run_subdomain_check(
            candidate=candidate,
            root_domain=root_domain,
            variant_kind=entry.get("variant_kind"),
            parent_candidate=entry.get("parent_candidate"),
            technique=entry.get("technique"),
            enumerate_wordlist=bool(entry.get("enumerate_wordlist", self.enumerate_wordlist)),
            wordlist=self.wordlist,
            enum_max_workers=self.enum_max_workers,
            filter_wildcards=self.filter_wildcards,
            weight_base=self.weight_base,
            crit_threshold=self.crit_threshold,
        )