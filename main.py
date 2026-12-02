"""Main execution handler for domain-risk enumeration, parallel checks, and scoring."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import logging
from pathlib import Path
import socket
import sqlite3
import sys
from typing import Any

from checks_tasks.cert_check import CertCheckTask
from checks_tasks.check_NLP import NlpCheckTask
from checks_tasks.Connections_check import ConnectionsCheckTask, probe_connection_chain
from checks_tasks.DNS_check import DnsCheckTask
from checks_tasks.pillow_check import PillowCheckTask, close_selenium_fetchers
from checks_tasks.subdomain_check import SubdomainCheckTask
from checks_tasks.Virustotal_IPDBAbuse import VirusTotalAbuseIpDbTask
from checks_tasks.Whois_RDAP import WhoisRdapCheckTask
from init_archive import get_run, get_runs, init_db
from load_nlp import NlpEngine, load_model
from parser import ParsedConfig, parse_args
from populate_archive import populate_domain_archive
import query_filter as query_cli
from score_calculator import CheckResult, EntryScoreCalculatorThread

logger = logging.getLogger(__name__)

_OFFLINE_ONLY_CHECKS: frozenset[str] = frozenset({"subdomain_check"})

_CONTROL_LABELS: dict[str, str] = {
    "cert_check": "CERT",
    "check_NLP": "NLP",
    "Connections_check": "CONN",
    "DNS_check": "DNS",
    "pillow_check": "IMG",
    "subdomain_check": "SUB",
    "WHOIS_RDAP": "WHOIS",
    "Virustotal.IPDBAbuse": "VT/IP",
}


"""
Configures the root logger format and verbosity level.
Input:
- level_name (str): Logging level name (e.g., 'INFO', 'DEBUG', 'WARNING').
"""
def _configure_logging(level_name: str) -> None:
    numeric_level = getattr(logging, level_name.upper(), logging.INFO)
    logging.basicConfig(
        level=numeric_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


"""
Determines whether check modules should run in online mode based on configuration settings.
Input:
- cfg (ParsedConfig): Parsed pipeline configuration object.
Output:
- bool: True if checks should execute in online mode, False otherwise.
"""
def _resolve_checks_online(cfg: ParsedConfig) -> bool:
    if cfg.checks_online is not None:
        return bool(cfg.checks_online)
    return cfg.mode.strip().lower() == "online"


"""
Initializes the per-domain SQLite archive and returns its resolved file path.
Input:
- cfg (ParsedConfig): Parsed pipeline configuration specifying domain, database path, or archive directory.
Output:
- Path: Path to the initialized SQLite archive file.
"""
def _initialize_archive(cfg: ParsedConfig) -> Path:
    if cfg.db_path is not None:
        db_path = cfg.db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        init_db(cfg.domain or db_path.stem, db_dir=db_path.parent)
        return db_path

    if not cfg.domain:
        raise ValueError("Specify --domain or --db.")

    return init_db(cfg.domain, db_dir=cfg.db_dir)


"""
Loads the centralized GGUF NLP model during the preliminary stage when NLP analysis is enabled.
Input:
- cfg (ParsedConfig): Parsed pipeline configuration indicating enabled checks and skip flags.
Output:
- NlpEngine | None: Loaded NLP engine instance, or None if skipped or loading fails.
"""
def _load_nlp_model(cfg: ParsedConfig) -> NlpEngine | None:
    if "check_NLP" not in cfg.enabled_checks:
        return None
    if cfg.skip_checks and cfg.skip_scoring:
        return None

    try:
        logger.info("Loading centralized NLP model for downstream analysis...")
        return load_model(verbose=False)
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "Failed to load NLP model; continuing without live NLP inference: %s",
            exc,
        )
        return None


"""
Populates the initialized SQLite archive with domain variants, subdomains, and the root domain.
Input:
- cfg (ParsedConfig): Parsed pipeline configuration controlling enumeration mode, fuzzers, and filters.
- db_path (Path): Path to the initialized SQLite archive file.
"""
def _populate_archive_stage(cfg: ParsedConfig, db_path: Path) -> None:
    if cfg.skip_populate:
        return
    if not cfg.domain:
        raise ValueError("--domain is required when populating the archive.")

    effective_timeout = (
        min(cfg.populate_timeout, 3.0) if cfg.mode == "offline" else cfg.populate_timeout
    )
    logger.info("Populating archive for root domain '%s' (mode=%s)...", cfg.domain, cfg.mode)
    populate_domain_archive(
        db_path=db_path,
        root_domain=cfg.domain,
        mode=cfg.mode,
        fuzzers=cfg.fuzzers,
        passive_variant_subdomains=cfg.passive_variant_subdomains,
        passive_subdomains_min_similarity=cfg.passive_subdomains_min_similarity,
        min_similarity=cfg.min_similarity,
        include_idn=cfg.include_idn,
        timeout=effective_timeout,
        deduplicate=cfg.deduplicate,
    )


"""
Checks whether a hostname resolves via DNS within the specified timeout.
Input:
- host (str): Hostname or domain to resolve.
- timeout (float): DNS lookup timeout in seconds (default: 2.5).
Output:
- bool: True if the hostname resolves through DNS, False otherwise.
"""
def _is_existing_dns(host: str, timeout: float = 2.5) -> bool:
    clean = host.strip().lower().rstrip(".")
    if not clean:
        return False
    prev_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        socket.getaddrinfo(clean, None)
        return True
    except OSError:
        return False
    finally:
        socket.setdefaulttimeout(prev_timeout)


"""
Checks whether a hostname is reachable over HTTP or HTTPS.
Input:
- host (str): Hostname or domain to probe.
- timeout (float): Connection timeout in seconds (default: 3.5).
- verify_tls (bool): Whether to enforce TLS certificate verification (default: False).
Output:
- bool: True if the host responds over HTTP/HTTPS, False otherwise.
"""
def _is_reachable_http(host: str, timeout: float = 3.5, verify_tls: bool = False) -> bool:
    clean = host.strip().lower().rstrip(".")
    if not clean:
        return False
    probe = probe_connection_chain(
        clean,
        schemes=("https", "http"),
        max_redirects=3,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    return bool(probe.get("reachable"))


"""
Evaluates online DNS existence and HTTP reachability for a single run entry.
Input:
- cfg (ParsedConfig): Parsed pipeline configuration specifying liveness filter flags and timeouts.
- entry (dict[str, Any]): Run entry dictionary containing candidate and root domain metadata.
Output:
- tuple[int, bool]: Tuple containing the run ID and a boolean indicating whether the entry passed liveness checks.
"""
def _evaluate_liveness(
    cfg: ParsedConfig,
    entry: dict[str, Any],
) -> tuple[int, bool]:
    run_id = int(entry["id"])
    candidate = str(entry.get("candidate") or "").strip().lower().rstrip(".")
    root_domain = str(entry.get("root_domain") or entry.get("target") or "").strip().lower().rstrip(".")

    if not candidate:
        return run_id, False
    if root_domain and candidate == root_domain:
        return run_id, True

    probe_timeout = min(cfg.timeout, 3.5)
    if cfg.only_existing and not _is_existing_dns(candidate, timeout=probe_timeout):
        return run_id, False

    if cfg.only_reachable and not _is_reachable_http(
        candidate,
        timeout=probe_timeout,
        verify_tls=cfg.verify_tls,
    ):
        return run_id, False

    return run_id, True


"""
Filters run entries in parallel to identify those passing online existence or reachability criteria.
Input:
- cfg (ParsedConfig): Parsed pipeline configuration containing online and liveness filter options.
- entries (list[dict[str, Any]]): List of run entries to evaluate.
- executor (ThreadPoolExecutor): Thread pool executor used to run liveness probes concurrently.
Output:
- set[int]: Set of run IDs that satisfy the active online liveness filters.
"""
def _filter_live_entries_online(
    cfg: ParsedConfig,
    entries: list[dict[str, Any]],
    executor: ThreadPoolExecutor,
) -> set[int]:
    checks_online = _resolve_checks_online(cfg)
    all_ids = {int(e["id"]) for e in entries if e.get("id") is not None}

    if not checks_online or (not cfg.only_existing and not cfg.only_reachable):
        return all_ids

    logger.info(
        "Filtering %d entries in online mode (only_existing=%s, only_reachable=%s)...",
        len(entries),
        cfg.only_existing,
        cfg.only_reachable,
    )

    live_ids: set[int] = set()
    futures = [
        executor.submit(_evaluate_liveness, cfg, entry)
        for entry in entries
        if entry.get("id") is not None
    ]
    for fut in as_completed(futures):
        rid, is_live = fut.result()
        if is_live:
            live_ids.add(rid)

    logger.info(
        "Online liveness filter kept %d/%d entries for full analysis.",
        len(live_ids),
        len(all_ids),
    )
    return live_ids


"""
Instantiates callable check task objects for all enabled check modules.
Input:
- cfg (ParsedConfig): Parsed pipeline configuration providing module-specific parameters.
- db_path (Path): Path to the SQLite archive file.
- nlp_engine (NlpEngine | None): Preloaded NLP engine instance, or None if unavailable.
Output:
- dict[str, Any]: Dictionary mapping enabled check module names to their configured callable task instances.
"""
def _build_check_callables(
    cfg: ParsedConfig,
    db_path: Path,
    nlp_engine: NlpEngine | None,
) -> dict[str, Any]:
    checks_online = _resolve_checks_online(cfg)
    callables: dict[str, Any] = {}

    for mod_name in cfg.enabled_checks:
        if mod_name == "cert_check":
            callables[mod_name] = CertCheckTask(
                online=checks_online,
                port=cfg.cert_port,
                timeout=cfg.timeout,
                use_cache=cfg.use_cache,
            )
        elif mod_name == "check_NLP":
            callables[mod_name] = NlpCheckTask(
                engine=nlp_engine,
                online=checks_online,
                timeout=cfg.timeout,
                verify_tls=cfg.verify_tls,
                root_context=cfg.root_context,
                root_keywords=list(cfg.root_keywords),
                max_chars=cfg.nlp_max_chars,
                max_keywords=cfg.nlp_max_keywords,
                db_path=db_path,
            )
        elif mod_name == "Connections_check":
            callables[mod_name] = ConnectionsCheckTask(
                online=checks_online,
                max_redirects=cfg.max_redirects,
                timeout=cfg.timeout,
                verify_tls=cfg.verify_tls,
                use_cache=cfg.use_cache,
                db_path=db_path,
            )
        elif mod_name == "DNS_check":
            callables[mod_name] = DnsCheckTask(
                record_types=tuple(cfg.dns_record_types),
                timeout=min(cfg.timeout, 5.0),
                nameservers=list(cfg.dns_nameservers) if cfg.dns_nameservers else None,
                use_cache=cfg.use_cache,
            )
        elif mod_name == "pillow_check":
            callables[mod_name] = PillowCheckTask(
                online=checks_online,
                screen_dir=cfg.screen_dir,
                compare_size=cfg.compare_size,
                root_screenshot_path=cfg.root_screenshot,
                allow_fallback_render=cfg.allow_fallback_render,
                use_cache=cfg.use_cache,
                db_path=db_path,
            )
        elif mod_name == "subdomain_check":
            callables[mod_name] = SubdomainCheckTask()
        elif mod_name == "WHOIS_RDAP":
            callables[mod_name] = WhoisRdapCheckTask(
                online=checks_online,
                timeout=max(cfg.timeout, 8.0),
            )
        elif mod_name == "Virustotal.IPDBAbuse":
            callables[mod_name] = VirusTotalAbuseIpDbTask(
                online=checks_online,
                vt_api_key=cfg.vt_api_key,
                abuseipdb_api_key=cfg.abuseipdb_api_key,
                resolve_ips=cfg.resolve_ips,
                max_ips=cfg.max_ips,
                abuse_max_age_days=cfg.abuse_max_age_days,
                timeout=max(cfg.timeout, 8.0),
                use_cache=cfg.use_cache,
            )

    return callables


"""
Selects target entries from the 'runs' table for analysis and scoring according to configured filters.
Input:
- cfg (ParsedConfig): Parsed pipeline configuration specifying selection criteria (run ID, candidate, cluster, label, or unscored).
- db_path (Path): Path to the SQLite archive file.
Output:
- list[dict[str, Any]]: List of selected run dictionaries.
"""
def _select_target_entries(cfg: ParsedConfig, db_path: Path) -> list[dict[str, Any]]:
    if cfg.run_id is not None:
        single = get_run(db_path, cfg.run_id)
        return [single] if single is not None else []

    if cfg.filter_candidate:
        return get_runs(db_path, candidate=cfg.filter_candidate)
    if cfg.filter_cluster:
        return get_runs(db_path, cluster=cfg.filter_cluster)
    if cfg.filter_label:
        return get_runs(db_path, label=cfg.filter_label)
    if cfg.unscored_only:
        return get_runs(db_path, unscored_only=True)
    return get_runs(db_path)


"""
Safely invokes a single check callable on a run entry, converting unexpected outputs or exceptions into structured error results.
Input:
- mod_name (str): Name of the check module being executed.
- task_fn (Any): Callable check task instance accepting a run entry dictionary.
- entry (dict[str, Any]): Run entry dictionary to analyze.
- candidate (str): Candidate domain or subdomain string associated with the entry.
Output:
- CheckResult: Normalized check result object representing the module outcome or error.
"""
def _invoke_single_check(
    mod_name: str,
    task_fn: Any,
    entry: dict[str, Any],
    candidate: str,
) -> CheckResult:
    try:
        result = task_fn(entry)
        if isinstance(result, CheckResult):
            return result
        if isinstance(result, dict):
            return CheckResult.from_dict(result)
        return CheckResult(
            control=mod_name,
            status="error",
            score=None,
            weight=0.0,
            critical=False,
            details={"candidate": candidate, "error": "unexpected_check_return_type"},
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("Check %s failed on %s: %s", mod_name, candidate, exc)
        return CheckResult(
            control=mod_name,
            status="error",
            score=None,
            weight=0.0,
            critical=False,
            details={
                "candidate": candidate,
                "error": f"{type(exc).__name__}: {exc}",
            },
        )


"""
Executes active check modules concurrently for a single run entry and computes its risk score in a dedicated thread.
Input:
- cfg (ParsedConfig): Parsed pipeline configuration providing scoring weights, thresholds, and polling settings.
- db_path (Path): Path to the SQLite archive file.
- entry (dict[str, Any]): Run entry dictionary to evaluate and score.
- active_callables (dict[str, Any]): Mapping of active check module names to their callable task instances.
- executor (ThreadPoolExecutor): Thread pool executor used to run check modules in parallel.
Output:
- tuple[int, float, str] | None: Tuple of (run_id, final_risk, final_class), or None if no checks ran or no score was produced.
"""
def _run_entry_checks_and_score(
    cfg: ParsedConfig,
    db_path: Path,
    entry: dict[str, Any],
    active_callables: dict[str, Any],
    executor: ThreadPoolExecutor,
) -> tuple[int, float, str] | None:
    raw_run_id = entry.get("id")
    if raw_run_id is None or not active_callables:
        return None
    run_id = int(raw_run_id)
    candidate = str(entry.get("candidate") or "")

    collector = EntryScoreCalculatorThread(
        db_path=db_path,
        run_id=run_id,
        expected_controls=len(active_callables),
        similarity_weight=cfg.similarity_weight,
        critical_boost=cfg.critical_boost,
        high_threshold=cfg.high_threshold,
        medium_threshold=cfg.medium_threshold,
        replace_existing=cfg.replace_existing_findings,
        poll_timeout=cfg.score_poll_timeout,
        name=f"ScoreCalc-{run_id}-{candidate[:24]}",
    )
    collector.start()

    futures = [
        executor.submit(_invoke_single_check, mod_name, task_fn, entry, candidate)
        for mod_name, task_fn in active_callables.items()
    ]

    for fut in as_completed(futures):
        collector.submit_result(fut.result())

    collector.finish()
    collector.wait_until_scored()
    collector.join(timeout=5.0)

    if collector.error is not None:
        raise RuntimeError(
            f"Score calculation failed for run_id={run_id} ({candidate}): {collector.error}"
        ) from collector.error

    if collector.final_score is None:
        return None

    final_risk, final_class, _ = collector.final_score
    return run_id, final_risk, final_class


"""
Formats a single finding's score or status into a compact string for terminal table display.
Input:
- finding (dict[str, Any] | None): Finding dictionary containing optional 'score' and 'status' fields.
Output:
- str: Formatted score ('0.00'), status tag ('skip'/'err'), or placeholder ('-').
"""
def _format_check_cell(finding: dict[str, Any] | None) -> str:
    if not finding:
        return "-"
    score = finding.get("score")
    if score is not None:
        return f"{float(score):.2f}"
    status = str(finding.get("status") or "").strip().lower()
    if status == "skipped":
        return "skip"
    if status == "error":
        return "err"
    return "-"


"""
Prints a unified hierarchical terminal table listing each domain, its subdomains, per-check scores, and final risk assessment.
Input:
- db_path (Path): Path to the SQLite archive file.
- root_domain (str | None): Optional root domain name used to filter and prioritize rows.
- limit (int): Maximum number of display rows to render (default: 100).
"""
def _print_unified_risk_table(
    db_path: Path,
    root_domain: str | None,
    *,
    limit: int = 100,
) -> None:
    clean_root = (root_domain or "").strip().lower().rstrip(".")
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        cols = {
            str(r["name"])
            for r in conn.execute("PRAGMA table_info(runs)").fetchall()
        }
        has_parent_col = "parent_candidate" in cols
        has_variant_kind = "variant_kind" in cols

        select_cols = ["id", "candidate", "risk", "risk_class", "similarity"]
        if has_parent_col:
            select_cols.append("parent_candidate")
        if has_variant_kind:
            select_cols.append("variant_kind")

        where_sql = "WHERE root_domain = ?" if clean_root and "root_domain" in cols else ""
        params: list[Any] = [clean_root] if where_sql else []

        run_rows = conn.execute(
            f"SELECT {', '.join(select_cols)} FROM runs {where_sql}",
            params,
        ).fetchall()

        if not run_rows:
            print(f"\nNessun dominio trovato per '{clean_root or db_path.name}'.")
            return

        run_ids = [int(r["id"]) for r in run_rows]
        placeholders = ",".join("?" for _ in run_ids)
        finding_rows = conn.execute(
            f"""
            SELECT run_id, control, status, score
            FROM findings
            WHERE run_id IN ({placeholders})
            ORDER BY id ASC
            """,
            run_ids,
        ).fetchall()
    finally:
        conn.close()

    # Map findings per run_id and collect all active controls in deterministic order
    findings_by_run: dict[int, dict[str, dict[str, Any]]] = {}
    seen_controls: list[str] = []
    for f in finding_rows:
        rid = int(f["run_id"])
        ctrl = str(f["control"] or "").strip()
        if not ctrl:
            continue
        findings_by_run.setdefault(rid, {})[ctrl] = {
            "status": f["status"],
            "score": f["score"],
        }
        if ctrl not in seen_controls:
            seen_controls.append(ctrl)

    ordered_controls = [c for c in _CONTROL_LABELS if c in seen_controls] + [
        c for c in seen_controls if c not in _CONTROL_LABELS
    ]

    # Build parent -> subdomains hierarchy
    entries: list[dict[str, Any]] = [dict(r) for r in run_rows]
    by_candidate: dict[str, dict[str, Any]] = {
        str(e["candidate"]).strip().lower().rstrip("."): e
        for e in entries
        if e.get("candidate")
    }

    children_by_parent: dict[str, list[dict[str, Any]]] = {}
    top_level: list[dict[str, Any]] = []

    for e in entries:
        cand = str(e.get("candidate") or "").strip().lower().rstrip(".")
        if not cand:
            continue

        parent_key: str | None = None
        if has_parent_col and e.get("parent_candidate"):
            raw_parent = str(e["parent_candidate"]).strip().lower().rstrip(".")
            if raw_parent and raw_parent != cand and raw_parent in by_candidate:
                parent_key = raw_parent

        if parent_key is None:
            # Infer parent by longest matching suffix among known candidates
            best_match = ""
            for other in by_candidate:
                if other != cand and cand.endswith("." + other) and len(other) > len(best_match):
                    best_match = other
            if best_match:
                parent_key = best_match

        if parent_key is not None:
            children_by_parent.setdefault(parent_key, []).append(e)
        else:
            top_level.append(e)

    """
    Computes a sort key prioritizing the root domain, followed by descending risk, descending similarity, and ascending ID.
    Input:
    - item (dict[str, Any]): Run entry dictionary to sort.
    Output:
    - tuple[int, float, float, int]: Sort tuple (is_root, -risk, -similarity, id).
    """
    def _sort_key(item: dict[str, Any]) -> tuple[int, float, float, int]:
        cand = str(item.get("candidate") or "").strip().lower().rstrip(".")
        is_root = 0 if (clean_root and cand == clean_root) else 1
        risk = float(item["risk"]) if item.get("risk") is not None else -1.0
        sim = float(item["similarity"]) if item.get("similarity") is not None else -1.0
        return (is_root, -risk, -sim, int(item["id"]))

    top_level.sort(key=_sort_key)

    # Flatten ordered rows up to limit
    display_rows: list[tuple[str, dict[str, Any]]] = []
    for parent in top_level:
        if len(display_rows) >= limit:
            break
        p_cand = str(parent.get("candidate") or "").strip().lower().rstrip(".")
        display_rows.append((p_cand, parent))

        subs = children_by_parent.get(p_cand, [])
        subs.sort(key=_sort_key)
        for sub in subs:
            if len(display_rows) >= limit:
                break
            s_cand = str(sub.get("candidate") or "").strip().lower().rstrip(".")
            display_rows.append((f"  └─ {s_cand}", sub))

    # Compute dynamic column widths
    dom_col_header = "DOMINIO / SOTTODOMINIO"
    dom_width = min(
        46,
        max(len(dom_col_header), *(len(label) for label, _ in display_rows)),
    )
    ctrl_headers = [_CONTROL_LABELS.get(c, c[:6].upper()) for c in ordered_controls]
    ctrl_widths = [max(5, len(h)) for h in ctrl_headers]

    header_parts = [f"{dom_col_header:<{dom_width}}"]
    for h, w in zip(ctrl_headers, ctrl_widths):
        header_parts.append(f"{h:>{w}}")
    header_parts.extend([f"{'RISK':>6}", f"{'CLASS':<6}"])

    header_line = " | ".join(header_parts)
    print(f"\nRisultati analisi domini e sottodomini ('{clean_root or db_path.name}'):")
    print(header_line)
    print("-" * len(header_line))

    for label, entry in display_rows:
        rid = int(entry["id"])
        run_findings = findings_by_run.get(rid, {})
        disp_label = label if len(label) <= dom_width else label[: dom_width - 1] + "…"
        row_parts = [f"{disp_label:<{dom_width}}"]

        for ctrl, w in zip(ordered_controls, ctrl_widths):
            cell = _format_check_cell(run_findings.get(ctrl))
            row_parts.append(f"{cell:>{w}}")

        risk_val = f"{float(entry['risk']):.4f}" if entry.get("risk") is not None else "-"
        r_class = str(entry.get("risk_class") or "-")[:6]
        row_parts.extend([f"{risk_val:>6}", f"{r_class:<6}"])
        print(" | ".join(row_parts))


"""
Prints the default unified risk summary table when table output is enabled and the archive exists.
Input:
- cfg (ParsedConfig): Parsed pipeline configuration specifying output format, summary flags, and row limits.
- db_path (Path): Path to the SQLite archive file.
"""
def _print_default_summary_tables(cfg: ParsedConfig, db_path: Path) -> None:
    if cfg.no_summary or cfg.output_format != "table":
        return
    if not db_path.is_file():
        return

    _print_unified_risk_table(db_path, cfg.domain, limit=max(25, int(cfg.limit)))


"""
Delegates archive query and inspection flags to the query_filter CLI module.
Input:
- cfg (ParsedConfig): Parsed pipeline configuration containing query, filter, and SQL options.
- db_path (Path): Path to the SQLite archive file.
Output:
- int: Exit status code returned by query_filter.main.
"""
def _execute_query_mode(cfg: ParsedConfig, db_path: Path) -> int:
    query_args: list[str] = [
        "--db",
        str(db_path),
        "--format",
        cfg.output_format,
        "--limit",
        str(cfg.limit),
    ]

    if cfg.summary:
        query_args.append("--summary")
    if cfg.list_runs:
        query_args.append("--runs")
    if cfg.run_id is not None:
        query_args.extend(["--run-id", str(cfg.run_id)])
    if cfg.list_findings:
        query_args.append("--findings")
    if cfg.findings_run_id is not None:
        query_args.extend(["--findings-run-id", str(cfg.findings_run_id)])
    if cfg.filter_target:
        query_args.extend(["--target", cfg.filter_target])
    if cfg.filter_candidate:
        query_args.extend(["--candidate", cfg.filter_candidate])
    if cfg.filter_risk_class:
        query_args.extend(["--risk-class", cfg.filter_risk_class])
    if cfg.filter_min_risk is not None:
        query_args.extend(["--min-risk", str(cfg.filter_min_risk)])
    if cfg.filter_technique:
        query_args.extend(["--technique", cfg.filter_technique])
    if cfg.filter_cluster:
        query_args.extend(["--cluster", cfg.filter_cluster])
    if cfg.filter_label:
        query_args.extend(["--label", cfg.filter_label])
    if cfg.filter_variant_kind:
        query_args.extend(["--variant-kind", cfg.filter_variant_kind])
    if cfg.filter_control:
        query_args.extend(["--control", cfg.filter_control])
    if cfg.critical_only:
        query_args.append("--critical-only")
    if cfg.custom_sql:
        query_args.extend(["--sql", cfg.custom_sql])
    if cfg.sql_params is not None:
        query_args.extend(["--params", json.dumps(cfg.sql_params, ensure_ascii=False)])
    if cfg.allow_write_sql:
        query_args.append("--allow-write")

    rc = query_cli.main(query_args)
    if (
        not cfg.no_summary
        and cfg.output_format == "text"
        and (cfg.summary or cfg.list_runs or cfg.list_findings)
    ):
        _print_unified_risk_table(db_path, cfg.domain, limit=max(25, int(cfg.limit)))
    return rc


"""
Orchestrates the full domain-risk pipeline including archive initialization, NLP loading, population, parallel checks, scoring, and reporting.
Input:
- cfg (ParsedConfig): Parsed pipeline configuration object.
Output:
- int: Process exit status code (0 on success, non-zero on query or execution failure).
"""
def run_pipeline(cfg: ParsedConfig) -> int:
    _configure_logging(cfg.log_level)

    db_path = _initialize_archive(cfg)
    if cfg.query_only:
        return _execute_query_mode(cfg, db_path)

    nlp_engine = _load_nlp_model(cfg)
    try:
        _populate_archive_stage(cfg, db_path)

        entries = _select_target_entries(cfg, db_path)
        if not cfg.skip_checks and not cfg.skip_scoring and entries:
            check_callables = _build_check_callables(cfg, db_path, nlp_engine)
            structural_only_callables = {
                k: v for k, v in check_callables.items() if k in _OFFLINE_ONLY_CHECKS
            }

            with ThreadPoolExecutor(max_workers=cfg.workers, thread_name_prefix="CheckWorker") as executor:
                live_ids = _filter_live_entries_online(cfg, entries, executor)
                logger.info(
                    "Running %d check modules across %d entries on %d worker threads...",
                    len(check_callables),
                    len(entries),
                    cfg.workers,
                )
                for entry in entries:
                    rid = int(entry["id"])
                    if rid in live_ids:
                        entry_callables = check_callables
                    else:
                        entry_callables = structural_only_callables
                    if not entry_callables:
                        continue
                    _run_entry_checks_and_score(
                        cfg=cfg,
                        db_path=db_path,
                        entry=entry,
                        active_callables=entry_callables,
                        executor=executor,
                    )

        has_explicit_query = bool(
            cfg.summary
            or cfg.list_runs
            or cfg.list_findings
            or cfg.findings_run_id is not None
            or cfg.filter_control
            or cfg.critical_only
            or cfg.custom_sql
            or cfg.filter_risk_class
            or cfg.filter_min_risk is not None
            or cfg.filter_technique
            or cfg.filter_cluster
            or cfg.filter_label
            or cfg.filter_variant_kind
        )
        if has_explicit_query:
            return _execute_query_mode(cfg, db_path)

        _print_default_summary_tables(cfg, db_path)
        return 0
    finally:
        close_selenium_fetchers()


"""
CLI entry point that parses command-line arguments and executes the domain-risk pipeline.
Input:
- argv (list[str] | None): Optional list of CLI arguments (default: None, uses sys.argv).
Output:
- int: Process exit status code (0 on success, 1 on handled error).
"""
def main(argv: list[str] | None = None) -> int:
    try:
        cfg = parse_args(argv)
        return run_pipeline(cfg)
    except (
        ValueError,
        FileNotFoundError,
        PermissionError,
        sqlite3.Error,
        json.JSONDecodeError,
        RuntimeError,
    ) as exc:
        print(f"Errore: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())