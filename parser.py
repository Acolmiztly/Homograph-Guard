"""CLI argument parser for the domain-risk enumeration, analysis, and query pipeline."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any

from init_archive import INTERNAL_DB_DIR
from populate_archive import ALL_DNSTWIST_FUZZERS

ALL_CHECK_MODULES: tuple[str, ...] = (
    "cert_check",
    "check_NLP",
    "Connections_check",
    "DNS_check",
    "pillow_check",
    "subdomain_check",
    "WHOIS_RDAP",
    "Virustotal.IPDBAbuse",
)


@dataclass
class ParsedConfig:
    """Normalized configuration built from CLI arguments."""

    # Target & storage
    domain: str | None = None
    db_path: Path | None = None
    db_dir: Path = INTERNAL_DB_DIR
    log_level: str = "INFO"

    # Pipeline stage toggles
    skip_populate: bool = False
    skip_checks: bool = False
    skip_scoring: bool = False
    query_only: bool = False
    unscored_only: bool = False

    # Population options (populate_archive.py)
    mode: str = "offline"
    fuzzers: list[str] = field(default_factory=lambda: list(ALL_DNSTWIST_FUZZERS))
    min_similarity: float | None = None
    include_idn: bool = True
    passive_variant_subdomains: bool = True
    passive_subdomains_min_similarity: float = 0.0
    deduplicate: bool = True
    populate_timeout: float = 10.0

    # Parallelism & shared check options (./checks_tasks/)
    workers: int = 8
    enabled_checks: list[str] = field(default_factory=lambda: list(ALL_CHECK_MODULES))
    checks_online: bool | None = None
    timeout: float = 6.0
    use_cache: bool = True

    # NLP check options (check_NLP.py)
    root_context: str = ""
    root_keywords: list[str] = field(default_factory=list)
    nlp_max_chars: int = 4000
    nlp_max_keywords: int = 10

    # DNS check options (DNS_check.py)
    dns_record_types: list[str] = field(
        default_factory=lambda: ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    )
    dns_nameservers: list[str] = field(default_factory=list)

    # TLS cert & connection check options (cert_check.py, Connections_check.py)
    cert_port: int = 443
    verify_tls: bool = False
    max_redirects: int = 8

    # Visual similarity check options (pillow_check.py)
    screen_dir: Path = field(
        default_factory=lambda: Path(__file__).resolve().parent / "Screen"
    )
    compare_size: tuple[int, int] = (640, 360)
    root_screenshot: Path | None = None
    allow_fallback_render: bool = False

    # Reputation check options (Virustotal.IPDBAbuse.py)
    vt_api_key: str | None = None
    abuseipdb_api_key: str | None = None
    abuse_max_age_days: int = 90
    max_ips: int = 5
    resolve_ips: bool = True

    # Score calculator options (score_calculator.py)
    similarity_weight: float = 0.0
    critical_boost: float = 0.15
    high_threshold: float = 0.75
    medium_threshold: float = 0.40
    replace_existing_findings: bool = True
    score_poll_timeout: float = 0.25

    # Query / inspection options (query.py)
    output_format: str = "table"
    limit: int = 50
    summary: bool = False
    no_summary: bool = False
    list_runs: bool = False
    run_id: int | None = None
    list_findings: bool = False
    findings_run_id: int | None = None
    filter_target: str | None = None
    filter_candidate: str | None = None
    filter_risk_class: str | None = None
    filter_min_risk: float | None = None
    filter_technique: str | None = None
    filter_cluster: str | None = None
    filter_label: str | None = None
    filter_variant_kind: str | None = None
    filter_control: str | None = None
    critical_only: bool = False
    custom_sql: str | None = None
    sql_params: Any = None
    allow_write_sql: bool = False

    # Online liveness filtering before checks
    only_existing: bool = False
    only_reachable: bool = False


"""
Splits a comma-separated string into a list of stripped, non-empty items.
Input:
- raw_value (str | None): Comma-separated string to split.
Output:
- list[str]: List of cleaned non-empty string values.
"""
def _split_csv(raw_value: str | None) -> list[str]:
    if not raw_value:
        return []
    return [part.strip() for part in raw_value.split(",") if part.strip()]


"""
Parses a 'WIDTHxHEIGHT' dimension string into a tuple of two positive integers.
Input:
- raw_size (str): Dimension string formatted as 'WIDTHxHEIGHT' or 'WIDTH,HEIGHT'.
Output:
- tuple[int, int]: Tuple containing positive (width, height) integer dimensions.
"""
def _parse_compare_size(raw_size: str) -> tuple[int, int]:
    normalized = raw_size.strip().lower().replace(",", "x")
    parts = normalized.split("x")
    if len(parts) != 2:
        raise ValueError(f"Invalid --compare-size value: {raw_size!r}. Use WIDTHxHEIGHT.")
    width = int(parts[0].strip())
    height = int(parts[1].strip())
    if width <= 0 or height <= 0:
        raise ValueError("--compare-size dimensions must be positive integers.")
    return (width, height)


"""
Resolves active check module names from selection and exclusion strings while preserving canonical order.
Input:
- selected_raw (str | None): Optional comma-separated string of check module names to include.
- excluded_raw (str | None): Optional comma-separated string of check module names to exclude.
Output:
- list[str]: Ordered list of active canonical check module names.
"""
def _resolve_checks(
    selected_raw: str | None,
    excluded_raw: str | None,
) -> list[str]:
    canonical_map = {name.lower(): name for name in ALL_CHECK_MODULES}
    if selected_raw:
        requested = _split_csv(selected_raw)
        resolved: list[str] = []
        for item in requested:
            key = item.lower()
            if key not in canonical_map:
                raise ValueError(
                    f"Unknown check module: {item!r}. Valid modules: {', '.join(ALL_CHECK_MODULES)}"
                )
            canonical = canonical_map[key]
            if canonical not in resolved:
                resolved.append(canonical)
        checks = resolved
    else:
        checks = list(ALL_CHECK_MODULES)

    if excluded_raw:
        excluded_keys = set()
        for item in _split_csv(excluded_raw):
            key = item.lower()
            if key not in canonical_map:
                raise ValueError(f"Unknown check module in --skip-checks: {item!r}")
            excluded_keys.add(canonical_map[key])
        checks = [c for c in checks if c not in excluded_keys]

    return checks


"""
Creates and configures the top-level CLI argument parser for the domain-risk analysis pipeline.
Output:
- argparse.ArgumentParser: Configured argument parser with all stage, module, scoring, and query options.
"""
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Domain-risk analysis pipeline: archive init, enumeration, parallel checks, scoring, and queries."
    )

    # Target & archive
    target_grp = parser.add_argument_group("Target & Archive")
    target_grp.add_argument("-d", "--domain", help="Root domain to analyze (e.g. example.com).")
    target_grp.add_argument("--db", type=Path, help="Explicit path to SQLite archive file.")
    target_grp.add_argument(
        "--db-dir",
        type=Path,
        default=INTERNAL_DB_DIR,
        help=f"Directory for per-domain SQLite files (default: {INTERNAL_DB_DIR}).",
    )
    target_grp.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        default="INFO",
        help="Logging verbosity (default: INFO).",
    )

    # Stage control
    stage_grp = parser.add_argument_group("Execution Stages")
    stage_grp.add_argument(
        "--skip-populate",
        action="store_true",
        help="Skip domain variant and passive subdomain enumeration.",
    )
    stage_grp.add_argument(
        "--skip-checks",
        action="store_true",
        help="Skip ./checks_tasks/ parallel check execution.",
    )
    stage_grp.add_argument(
        "--skip-scoring",
        action="store_true",
        help="Skip EntryScoreCalculatorThread score calculation and update.",
    )
    stage_grp.add_argument(
        "--query-only",
        action="store_true",
        help="Run only archive query/inspection commands without modifying data.",
    )
    stage_grp.add_argument(
        "--unscored",
        action="store_true",
        help="Process or filter only runs with last_scored_at IS NULL.",
    )

    # Population options
    pop_grp = parser.add_argument_group("Archive Population (populate_archive.py)")
    pop_grp.add_argument(
        "--mode",
        choices=("offline", "online"),
        default="offline",
        help="Variant enumeration mode: offline (local dnstwist) or online (dnstwister API).",
    )
    pop_grp.add_argument(
        "--fuzzers",
        help="Comma-separated dnstwist fuzzers (default: all fuzzers including subdomain).",
    )
    pop_grp.add_argument(
        "--min-similarity",
        type=float,
        default=0.85,
        help="Minimum string similarity threshold [0.0..1.0] for candidate variants.",
    )
    pop_grp.add_argument(
        "--include-idn",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Include or exclude IDN/Punycode candidate variants (default: enabled).",
    )
    pop_grp.add_argument(
        "--passive-variant-subdomains",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Enumerate passive subdomains on aggregated variant domains (default: enabled).",
    )
    pop_grp.add_argument(
        "--passive-subdomains-min-similarity",
        type=float,
        default=0.0,
        help="Minimum similarity required to query passive subdomains for a variant (default: 0.0).",
    )
    pop_grp.add_argument(
        "--deduplicate",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Deduplicate run rows when inserting into archive (default: enabled).",
    )
    pop_grp.add_argument(
        "--populate-timeout",
        type=float,
        default=10.0,
        help="Network timeout in seconds for enumeration requests (default: 10.0).",
    )

    # Parallel check runner options
    chk_grp = parser.add_argument_group("Parallel Check Runner (./checks_tasks/)")
    chk_grp.add_argument(
        "-w",
        "--workers",
        type=int,
        default=8,
        help="Number of worker threads for parallel checks (default: 8).",
    )
    chk_grp.add_argument(
        "--checks",
        help=f"Comma-separated check modules to run ({', '.join(ALL_CHECK_MODULES)}).",
    )
    chk_grp.add_argument(
        "--skip-check-modules",
        help="Comma-separated check modules to exclude from execution.",
    )
    chk_grp.add_argument(
        "--checks-online",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Override online/offline behavior for network-capable check modules.",
    )
    chk_grp.add_argument(
        "--timeout",
        type=float,
        default=6.0,
        help="Default timeout in seconds for individual checks (default: 6.0).",
    )
    chk_grp.add_argument(
        "--cache",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Enable or disable in-memory thread-safe caches across checks (default: enabled).",
    )
    chk_grp.add_argument(
        "--only-existing",
        action="store_true",
        default=True,
        help="In online mode, run full checks only on candidates that resolve via DNS.",
    )
    chk_grp.add_argument(
        "--only-reachable",
        action="store_true",
        default=True,
        help="In online mode, run full checks only on candidates reachable over HTTP/HTTPS.",
    )

    # Module-specific options
    mod_grp = parser.add_argument_group("Check Module Parameters")
    mod_grp.add_argument("--root-context", default="", help="Reference NLP context for root domain.")
    mod_grp.add_argument(
        "--root-keywords",
        help="Comma-separated reference NLP keywords for root domain.",
    )
    mod_grp.add_argument(
        "--nlp-max-chars",
        type=int,
        default=4000,
        help="Max characters passed to NLP engine per page/text (default: 4000).",
    )
    mod_grp.add_argument(
        "--nlp-max-keywords",
        type=int,
        default=10,
        help="Max keywords extracted per analysis (default: 10).",
    )
    mod_grp.add_argument(
        "--dns-record-types",
        default="A,AAAA,MX,NS,TXT,CNAME,SOA",
        help="Comma-separated DNS record types to query (default: A,AAAA,MX,NS,TXT,CNAME,SOA).",
    )
    mod_grp.add_argument(
        "--dns-nameservers",
        help="Comma-separated custom DNS resolver IPs.",
    )
    mod_grp.add_argument(
        "--cert-port",
        type=int,
        default=443,
        help="TLS port for certificate inspection (default: 443).",
    )
    mod_grp.add_argument(
        "--verify-tls",
        action="store_true",
        help="Enforce strict TLS certificate verification during connection probes.",
    )
    mod_grp.add_argument(
        "--max-redirects",
        type=int,
        default=8,
        help="Maximum HTTP/HTTPS redirect hops to follow (default: 8).",
    )
    mod_grp.add_argument(
        "--screen-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "Screen",
        help="Directory where screenshots are stored/loaded (default: ./Screen).",
    )
    mod_grp.add_argument(
        "--compare-size",
        default="640x360",
        help="Normalized image dimensions WIDTHxHEIGHT for Pillow comparison (default: 640x360).",
    )
    mod_grp.add_argument(
        "--root-screenshot",
        type=Path,
        default=None,
        help="Explicit reference screenshot path for the root domain.",
    )
    mod_grp.add_argument(
        "--allow-fallback-render",
        action="store_true",
        help="Render fallback preview images with Pillow if no live screenshot exists.",
    )
    mod_grp.add_argument("--vt-api-key", help="VirusTotal API v3 key (or env VT_API_KEY).")
    mod_grp.add_argument(
        "--abuseipdb-api-key",
        help="AbuseIPDB API v2 key (or env ABUSEIPDB_API_KEY).",
    )
    mod_grp.add_argument(
        "--abuse-max-age-days",
        type=int,
        default=90,
        help="AbuseIPDB maxAgeInDays lookback window (default: 90).",
    )
    mod_grp.add_argument(
        "--max-ips",
        type=int,
        default=5,
        help="Maximum candidate IPs checked against reputation APIs (default: 5).",
    )
    mod_grp.add_argument(
        "--resolve-ips",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Resolve candidate IPs automatically when none are supplied (default: enabled).",
    )

    # Score calculator options
    score_grp = parser.add_argument_group("Score Calculator (score_calculator.py)")
    score_grp.add_argument(
        "--similarity-weight",
        type=float,
        default=0.0,
        help="Optional weight blended with base string similarity in scoring (default: 0.0).",
    )
    score_grp.add_argument(
        "--critical-boost",
        type=float,
        default=0.15,
        help="Risk boost added per critical control up to +0.25 (default: 0.15).",
    )
    score_grp.add_argument(
        "--high-threshold",
        type=float,
        default=0.75,
        help="Score threshold for 'high' risk_class (default: 0.75).",
    )
    score_grp.add_argument(
        "--medium-threshold",
        type=float,
        default=0.40,
        help="Score threshold for 'medium' risk_class (default: 0.40).",
    )
    score_grp.add_argument(
        "--replace-existing-findings",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Replace prior findings for a run before inserting new ones (default: enabled).",
    )
    score_grp.add_argument(
        "--score-poll-timeout",
        type=float,
        default=0.25,
        help="Queue poll timeout in seconds for EntryScoreCalculatorThread (default: 0.25).",
    )

    # Query & reporting options
    qry_grp = parser.add_argument_group("Archive Query & Output (query.py)")
    qry_grp.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format for query results (default: table).",
    )
    qry_grp.add_argument(
        "--limit",
        type=int,
        default=50,
        help="Max rows returned in list queries (default: 50; -1 for unlimited).",
    )
    qry_grp.add_argument("--summary", action="store_true", help="Show archive summary.")
    qry_grp.add_argument(
        "--no-summary",
        action="store_true",
        help="Suppress default summary tables printed at the end of a run.",
    )
    qry_grp.add_argument("--runs", action="store_true", help="List/filter rows from runs.")
    qry_grp.add_argument(
        "--list-runs",
        action="store_true",
        help="Alias for --runs: list/filter rows from runs.",
    )
    qry_grp.add_argument("--run-id", type=int, help="Inspect a single run and its findings.")
    qry_grp.add_argument(
        "--findings",
        action="store_true",
        help="List/filter rows from findings.",
    )
    qry_grp.add_argument(
        "--findings-run-id",
        type=int,
        help="Filter findings by run_id.",
    )
    qry_grp.add_argument("--target", help="Filter runs by target.")
    qry_grp.add_argument("--candidate", help="Filter runs by candidate domain/subdomain.")
    qry_grp.add_argument("--risk-class", help="Filter runs by risk_class (high, medium, low).")
    qry_grp.add_argument("--min-risk", type=float, help="Filter runs with risk >= MIN_RISK.")
    qry_grp.add_argument("--technique", help="Filter runs by generation technique.")
    qry_grp.add_argument("--cluster", help="Filter runs by cluster.")
    qry_grp.add_argument("--label", help="Filter runs by label.")
    qry_grp.add_argument("--variant-kind", help="Filter runs by variant_kind.")
    qry_grp.add_argument("--control", help="Filter findings by control module name.")
    qry_grp.add_argument(
        "--critical-only",
        action="store_true",
        help="Show only critical findings (critical == 1).",
    )
    qry_grp.add_argument("--sql", help="Custom SQL query to run against the SQLite archive.")
    qry_grp.add_argument("--params", help="JSON array or object of bind parameters for --sql.")
    qry_grp.add_argument(
        "--allow-write",
        action="store_true",
        help="Allow write/DDL SQL statements when using --sql.",
    )

    return parser


"""
Parses and validates command-line arguments into a normalized ParsedConfig instance.
Input:
- argv (list[str] | None): Optional list of CLI argument strings (default: None, uses sys.argv).
Output:
- ParsedConfig: Normalized and validated pipeline configuration object.
"""
def parse_args(argv: list[str] | None = None) -> ParsedConfig:
    parser = build_parser()
    ns = parser.parse_args(argv)

    if ns.workers < 1:
        raise ValueError("--workers must be >= 1.")
    if ns.timeout <= 0 or ns.populate_timeout <= 0 or ns.score_poll_timeout <= 0:
        raise ValueError("Timeouts must be positive numbers.")
    if ns.min_similarity is not None and not (0.0 <= ns.min_similarity <= 1.0):
        raise ValueError("--min-similarity must be within [0.0, 1.0].")
    if not (0.0 <= ns.passive_subdomains_min_similarity <= 1.0):
        raise ValueError("--passive-subdomains-min-similarity must be within [0.0, 1.0].")
    if not (0.0 <= ns.medium_threshold <= ns.high_threshold <= 1.0):
        raise ValueError("Risk thresholds must satisfy 0.0 <= medium <= high <= 1.0.")

    sql_params: Any = None
    if ns.params is not None:
        sql_params = json.loads(ns.params)

    checks = _resolve_checks(ns.checks, ns.skip_check_modules)
    fuzzers = _split_csv(ns.fuzzers) if ns.fuzzers else list(ALL_DNSTWIST_FUZZERS)
    dns_types = [t.upper() for t in _split_csv(ns.dns_record_types)] or [
        "A",
        "AAAA",
        "MX",
        "NS",
        "TXT",
        "CNAME",
        "SOA",
    ]

    wants_runs = bool(ns.runs or ns.list_runs)

    is_query_explicit = bool(
        ns.query_only
        or ns.summary
        or wants_runs
        or ns.run_id is not None
        or ns.findings
        or ns.findings_run_id is not None
        or ns.control
        or ns.critical_only
        or ns.sql
    )

    return ParsedConfig(
        domain=ns.domain.strip().lower().rstrip(".") if ns.domain else None,
        db_path=ns.db.expanduser().resolve() if ns.db else None,
        db_dir=ns.db_dir.expanduser().resolve(),
        log_level=ns.log_level,
        skip_populate=bool(ns.skip_populate),
        skip_checks=bool(ns.skip_checks),
        skip_scoring=bool(ns.skip_scoring),
        query_only=bool(ns.query_only or (is_query_explicit and not ns.domain and not ns.db and ns.skip_populate)),
        unscored_only=bool(ns.unscored),
        mode=ns.mode,
        fuzzers=fuzzers,
        min_similarity=ns.min_similarity,
        include_idn=bool(ns.include_idn),
        passive_variant_subdomains=bool(ns.passive_variant_subdomains),
        passive_subdomains_min_similarity=float(ns.passive_subdomains_min_similarity),
        deduplicate=bool(ns.deduplicate),
        populate_timeout=float(ns.populate_timeout),
        workers=int(ns.workers),
        enabled_checks=checks,
        checks_online=ns.checks_online,
        timeout=float(ns.timeout),
        use_cache=bool(ns.cache),
        root_context=str(ns.root_context or ""),
        root_keywords=_split_csv(ns.root_keywords),
        nlp_max_chars=max(1, int(ns.nlp_max_chars)),
        nlp_max_keywords=max(1, int(ns.nlp_max_keywords)),
        dns_record_types=dns_types,
        dns_nameservers=_split_csv(ns.dns_nameservers),
        cert_port=int(ns.cert_port),
        verify_tls=bool(ns.verify_tls),
        max_redirects=max(0, int(ns.max_redirects)),
        screen_dir=ns.screen_dir.expanduser().resolve(),
        compare_size=_parse_compare_size(ns.compare_size),
        root_screenshot=ns.root_screenshot.expanduser().resolve() if ns.root_screenshot else None,
        allow_fallback_render=bool(ns.allow_fallback_render),
        vt_api_key=ns.vt_api_key,
        abuseipdb_api_key=ns.abuseipdb_api_key,
        abuse_max_age_days=max(1, int(ns.abuse_max_age_days)),
        max_ips=max(1, int(ns.max_ips)),
        resolve_ips=bool(ns.resolve_ips),
        similarity_weight=float(ns.similarity_weight),
        critical_boost=float(ns.critical_boost),
        high_threshold=float(ns.high_threshold),
        medium_threshold=float(ns.medium_threshold),
        replace_existing_findings=bool(ns.replace_existing_findings),
        score_poll_timeout=float(ns.score_poll_timeout),
        output_format=ns.format,
        limit=int(ns.limit),
        summary=bool(ns.summary),
        no_summary=bool(ns.no_summary),
        list_runs=wants_runs,
        run_id=ns.run_id,
        list_findings=bool(ns.findings),
        findings_run_id=ns.findings_run_id,
        filter_target=ns.target,
        filter_candidate=ns.candidate,
        filter_risk_class=ns.risk_class,
        filter_min_risk=ns.min_risk,
        filter_technique=ns.technique,
        filter_cluster=ns.cluster,
        filter_label=ns.label,
        filter_variant_kind=ns.variant_kind,
        filter_control=ns.control,
        critical_only=bool(ns.critical_only),
        custom_sql=ns.sql,
        sql_params=sql_params,
        allow_write_sql=bool(ns.allow_write),
        only_existing=bool(ns.only_existing),
        only_reachable=bool(ns.only_reachable),
    )