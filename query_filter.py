"""CLI tool to query domain SQLite archives using preset filters or custom SQL."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sqlite3
import sys
from typing import Any

from init_archive import (
    INTERNAL_DB_DIR,
    _decode_finding_row,
    _decode_run_row,
    get_db_path,
    get_findings,
    get_run,
    get_runs,
    open_connection,
    summarize_runs,
    transaction,
)

_WRITE_SQL_PATTERN = re.compile(
    r"^\s*(?:--[^\n]*\n\s*|/\*[\s\S]*?\*/\s*)*"
    r"(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE|ATTACH|DETACH|VACUUM|REINDEX)\b",
    re.IGNORECASE,
)


"""
Resolves and validates the target SQLite archive file path from --db or --domain.
Input:
- domain (str | None): Optional root domain name used to resolve the default archive path.
- db_arg (str | Path | None): Optional explicit path to a SQLite archive file.
- db_dir (Path): Base directory containing per-domain SQLite archives.
Output:
- Path: Resolved path to the existing SQLite archive file.
"""
def _resolve_db_path(
    domain: str | None,
    db_arg: str | Path | None,
    db_dir: Path,
) -> Path:
    if db_arg:
        path = Path(db_arg).expanduser().resolve()
    elif domain:
        path = get_db_path(domain, db_dir=db_dir).resolve()
    else:
        raise ValueError("Specify either --domain or --db.")

    if not path.is_file():
        raise FileNotFoundError(f"SQLite archive not found: {path}")
    return path


"""
Formats and truncates a cell value compactly for ASCII terminal table rendering.
Input:
- val (Any): Cell value to format as a single-line string.
- width (int): Maximum character width before truncating with an ellipsis (default: 44).
Output:
- str: Compact string representation suitable for table display.
"""
def _truncate(val: Any, width: int = 44) -> str:
    if val is None:
        return "-"
    if isinstance(val, (dict, list)):
        text = json.dumps(val, ensure_ascii=False)
    else:
        text = str(val)
    text = " ".join(text.split())
    if len(text) <= width:
        return text
    return text[: max(0, width - 1)] + "…"


"""
Renders a list of dictionaries as a formatted ASCII table in the terminal.
Input:
- rows (list[dict[str, Any]]): List of row dictionaries to display.
- columns (list[str] | None): Optional ordered list of column names to render (default: None, uses keys of the first row).
"""
def _print_table(rows: list[dict[str, Any]], columns: list[str] | None = None) -> None:
    if not rows:
        print("(nessun risultato)")
        return

    cols = columns or list(rows[0].keys())
    widths: dict[str, int] = {col: len(col) for col in cols}
    formatted_rows: list[dict[str, str]] = []

    for row in rows:
        formatted: dict[str, str] = {}
        for col in cols:
            cell = _truncate(row.get(col), width=46)
            formatted[col] = cell
            widths[col] = max(widths[col], len(cell))
        formatted_rows.append(formatted)

    header = " | ".join(col.ljust(widths[col]) for col in cols)
    separator = "-+-".join("-" * widths[col] for col in cols)
    print(header)
    print(separator)
    for frow in formatted_rows:
        print(" | ".join(frow[col].ljust(widths[col]) for col in cols))


"""
Prints query output in either JSON or formatted ASCII table representation.
Input:
- payload (Any): Data structure (dictionary, list of dictionaries, or scalar) to display.
- fmt (str): Output format ('json' or 'table').
- columns (list[str] | None): Optional ordered list of columns when rendering a list as a table (default: None).
"""
def _emit_output(payload: Any, *, fmt: str, columns: list[str] | None = None) -> None:
    if fmt == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))
        return

    if isinstance(payload, dict):
        as_rows = [{"campo": k, "valore": v} for k, v in payload.items()]
        _print_table(as_rows, columns=["campo", "valore"])
    elif isinstance(payload, list):
        _print_table(payload, columns=columns)
    else:
        print(payload)


"""
Decodes known 'runs' or 'findings' row structures returned by custom SQL queries into dictionaries.
Input:
- fetched (list[sqlite3.Row]): List of SQLite Row objects returned by a query.
Output:
- list[dict[str, Any]]: List of dictionaries with JSON fields decoded where applicable.
"""
def _decode_sql_rows(fetched: list[sqlite3.Row]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in fetched:
        d = dict(r)
        if {"id", "candidate", "risk", "similarity"}.issubset(d.keys()):
            decoded = _decode_run_row(r)
            if decoded is not None:
                out.append(decoded)
                continue
        if {"id", "run_id", "control", "details"}.issubset(d.keys()):
            decoded_f = _decode_finding_row(r)
            if decoded_f is not None:
                out.append(decoded_f)
                continue
        out.append(d)
    return out


"""
Fetches and filters rows from the 'runs' table according to parsed CLI filter options.
Input:
- db_path (Path): Path to the SQLite archive file.
- args (argparse.Namespace): Parsed CLI arguments containing run filter criteria and row limit.
Output:
- list[dict[str, Any]]: Filtered and bounded list of run dictionaries.
"""
def _filter_runs(
    db_path: Path,
    args: argparse.Namespace,
) -> list[dict[str, Any]]:
    single_filters = [
        bool(args.target),
        bool(args.candidate),
        bool(args.risk_class),
        bool(args.technique),
        bool(args.variant_kind),
        bool(args.cluster),
        bool(args.label),
        bool(args.unscored),
    ]

    if sum(single_filters) == 1 and args.min_risk is None:
        if args.unscored:
            rows = get_runs(db_path, unscored_only=True)
        elif args.target:
            rows = get_runs(db_path, target=args.target)
        elif args.candidate:
            rows = get_runs(db_path, candidate=args.candidate)
        elif args.risk_class:
            rows = get_runs(db_path, risk_class=args.risk_class)
        elif args.technique:
            rows = get_runs(db_path, technique=args.technique)
        elif args.variant_kind:
            rows = get_runs(db_path, variant_kind=args.variant_kind)
        elif args.cluster:
            rows = get_runs(db_path, cluster=args.cluster)
        else:
            rows = get_runs(db_path, label=args.label)
    else:
        rows = get_runs(db_path)

    if args.target:
        t_clean = args.target.strip().lower().rstrip(".")
        rows = [r for r in rows if str(r.get("target") or "").lower() == t_clean]
    if args.candidate:
        c_clean = args.candidate.strip().lower().rstrip(".")
        rows = [r for r in rows if str(r.get("candidate") or "").lower() == c_clean]
    if args.risk_class:
        rows = [
            r
            for r in rows
            if str(r.get("risk_class") or "").lower() == args.risk_class.strip().lower()
        ]
    if args.technique:
        rows = [
            r
            for r in rows
            if str(r.get("technique") or "").lower() == args.technique.strip().lower()
        ]
    if args.variant_kind:
        rows = [
            r
            for r in rows
            if str(r.get("variant_kind") or "").lower()
            == args.variant_kind.strip().lower()
        ]
    if args.cluster:
        rows = [r for r in rows if str(r.get("cluster") or "") == args.cluster.strip()]
    if args.label:
        rows = [
            r
            for r in rows
            if str(r.get("label") or "").lower() == args.label.strip().lower()
        ]
    if args.min_risk is not None:
        rows = [r for r in rows if float(r.get("risk") or 0.0) >= float(args.min_risk)]

    if args.limit is not None and args.limit >= 0:
        rows = rows[: args.limit]
    return rows


"""
Fetches and filters rows from the 'findings' table according to parsed CLI filter options.
Input:
- db_path (Path): Path to the SQLite archive file.
- args (argparse.Namespace): Parsed CLI arguments containing finding filter criteria and row limit.
Output:
- list[dict[str, Any]]: Filtered and bounded list of finding dictionaries.
"""
def _filter_findings(
    db_path: Path,
    args: argparse.Namespace,
) -> list[dict[str, Any]]:
    if args.findings_run_id is not None:
        rows = get_findings(db_path, run_id=args.findings_run_id)
    elif args.control:
        rows = get_findings(db_path, control=args.control)
    else:
        rows = get_findings(db_path)

    if args.control:
        rows = [
            f
            for f in rows
            if str(f.get("control") or "").lower() == args.control.strip().lower()
        ]
    if args.critical_only:
        rows = [f for f in rows if int(f.get("critical") or 0) == 1]

    if args.limit is not None and args.limit >= 0:
        rows = rows[: args.limit]
    return rows


"""
Executes a custom SQL statement against the archive while enforcing write/DDL safety restrictions.
Input:
- db_path (Path): Path to the SQLite archive file.
- sql (str): Custom SQL query string to execute.
- raw_params (str | None): Optional JSON-encoded list or dictionary of SQL bind parameters.
- allow_write (bool): Whether write or DDL statements (INSERT, UPDATE, DELETE, etc.) are permitted.
Output:
- dict[str, Any] | list[dict[str, Any]]: Affected row summary for write statements, or decoded rows for SELECT queries.
"""
def _run_custom_sql(
    db_path: Path,
    sql: str,
    raw_params: str | None,
    *,
    allow_write: bool,
) -> dict[str, Any] | list[dict[str, Any]]:
    if not allow_write and _WRITE_SQL_PATTERN.match(sql):
        raise PermissionError(
            "Write/DDL SQL statements are blocked by default. Pass --allow-write to execute them."
        )

    params: list[Any] = []
    if raw_params:
        parsed = json.loads(raw_params)
        if isinstance(parsed, list):
            params = parsed
        elif isinstance(parsed, dict):
            return _run_named_sql(db_path, sql, parsed, allow_write=allow_write)
        else:
            raise ValueError("--params must be a JSON array or object.")

    conn = open_connection(db_path)
    try:
        if allow_write and _WRITE_SQL_PATTERN.match(sql):
            with transaction(conn):
                cur = conn.execute(sql, params)
                return {"affected_rows": cur.rowcount, "lastrowid": cur.lastrowid}

        cur = conn.execute(sql, params)
        return _decode_sql_rows(cur.fetchall())
    finally:
        conn.close()


"""
Executes a custom SQL statement using a dictionary of named bind parameters.
Input:
- db_path (Path): Path to the SQLite archive file.
- sql (str): Custom SQL query string containing named parameter placeholders.
- params (dict[str, Any]): Dictionary mapping parameter names to bound values.
- allow_write (bool): Whether write or DDL statements are permitted.
Output:
- dict[str, Any] | list[dict[str, Any]]: Affected row summary for write statements, or decoded rows for SELECT queries.
"""
def _run_named_sql(
    db_path: Path,
    sql: str,
    params: dict[str, Any],
    *,
    allow_write: bool,
) -> dict[str, Any] | list[dict[str, Any]]:
    conn = open_connection(db_path)
    try:
        if allow_write and _WRITE_SQL_PATTERN.match(sql):
            with transaction(conn):
                cur = conn.execute(sql, params)
                return {"affected_rows": cur.rowcount, "lastrowid": cur.lastrowid}
        cur = conn.execute(sql, params)
        return _decode_sql_rows(cur.fetchall())
    finally:
        conn.close()


"""
Creates and configures the CLI argument parser for querying per-domain SQLite archives.
Output:
- argparse.ArgumentParser: Configured argument parser with preset filter and custom SQL options.
"""
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Query a per-domain SQLite archive using preset filters or custom SQL."
    )
    parser.add_argument("--domain", help="Root domain name (resolves .archive/<domain>.sqlite3).")
    parser.add_argument("--db", help="Explicit path to a .sqlite3 archive file.")
    parser.add_argument(
        "--db-dir",
        type=Path,
        default=INTERNAL_DB_DIR,
        help=f"Base archive directory when using --domain (default: {INTERNAL_DB_DIR}).",
    )
    parser.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=50,
        help="Maximum rows to display for list queries (default: 50; use -1 for unlimited).",
    )

    # Preset query modes
    parser.add_argument("--summary", action="store_true", help="Show aggregate archive summary.")
    parser.add_argument("--runs", action="store_true", help="Query entries from runs table.")
    parser.add_argument("--run-id", type=int, help="Show a single run entry and its findings.")
    parser.add_argument("--findings", action="store_true", help="Query entries from findings table.")
    parser.add_argument(
        "--findings-run-id",
        type=int,
        help="Query findings linked to a specific run_id.",
    )

    # Run filter options
    parser.add_argument("--target", help="Filter runs by target.")
    parser.add_argument("--candidate", help="Filter runs by candidate domain/subdomain.")
    parser.add_argument("--risk-class", help="Filter runs by risk_class (high, medium, low).")
    parser.add_argument("--min-risk", type=float, help="Filter runs with risk >= MIN_RISK.")
    parser.add_argument("--technique", help="Filter runs by generation technique.")
    parser.add_argument("--cluster", help="Filter runs by cluster.")
    parser.add_argument("--label", help="Filter runs by label.")
    parser.add_argument("--variant-kind", help="Filter runs by variant_kind.")
    parser.add_argument("--unscored", action="store_true", help="Filter unscored runs.")

    # Finding filter options
    parser.add_argument("--control", help="Filter findings by control module name.")
    parser.add_argument(
        "--critical-only",
        action="store_true",
        help="Filter findings where critical == 1.",
    )

    # Custom SQL options
    parser.add_argument("--sql", help="Execute a custom SQL query.")
    parser.add_argument("--params", help="JSON array or object of SQL bind parameters.")
    parser.add_argument(
        "--allow-write",
        action="store_true",
        help="Allow INSERT/UPDATE/DELETE/DDL statements when using --sql.",
    )

    return parser


"""
Entry point for executing CLI archive queries, preset filters, and custom SQL commands.
Input:
- argv (list[str] | None): Optional list of CLI arguments (default: None, uses sys.argv).
Output:
- int: Process exit status code (0 on success, 1 on error or missing record).
"""
def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        db_path = _resolve_db_path(args.domain, args.db, args.db_dir)

        if args.sql:
            result = _run_custom_sql(
                db_path,
                args.sql,
                args.params,
                allow_write=args.allow_write,
            )
            _emit_output(result, fmt=args.format)
            return 0

        if args.summary:
            _emit_output(summarize_runs(db_path), fmt=args.format)
            return 0

        if args.run_id is not None:
            run_item = get_run(db_path, args.run_id)
            if run_item is None:
                print(f"Nessun run trovato con id={args.run_id}", file=sys.stderr)
                return 1
            run_findings = get_findings(db_path, run_id=args.run_id)
            if args.format == "json":
                _emit_output({"run": run_item, "findings": run_findings}, fmt="json")
            else:
                print("=== RUN ===")
                _emit_output(run_item, fmt="table")
                print("\n=== FINDINGS ===")
                _emit_output(
                    run_findings,
                    fmt="table",
                    columns=["id", "control", "status", "score", "weight", "critical"],
                )
            return 0

        if (
            args.findings
            or args.findings_run_id is not None
            or args.control
            or args.critical_only
        ):
            f_rows = _filter_findings(db_path, args)
            _emit_output(
                f_rows,
                fmt=args.format,
                columns=["id", "run_id", "control", "status", "score", "weight", "critical"],
            )
            return 0

        r_rows = _filter_runs(db_path, args)
        _emit_output(
            r_rows,
            fmt=args.format,
            columns=[
                "id",
                "candidate",
                "variant_kind",
                "parent_candidate",
                "similarity",
                "risk",
                "risk_class",
                "cluster",
            ],
        )
        return 0
    except (ValueError, FileNotFoundError, PermissionError, sqlite3.Error, json.JSONDecodeError) as exc:
        print(f"Errore: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())