"""Core per-domain SQLite database with predefined queries for runs and findings."""

from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any

# Fixed directory to host the internal archive for the single domain.
INTERNAL_DB_DIR: Path = Path(__file__).resolve().parent / ".archive"

ALLOWED_RUN_UPDATE_FIELDS: frozenset[str] = frozenset(
    {
        "ts",
        "root_domain",
        "target",
        "candidate",
        "technique",
        "variant_kind",
        "parent_candidate",
        "similarity",
        "risk",
        "risk_class",
        "notes",
        "ascii",
        "is_idn",
        "cluster",
        "label",
        "source_mode",
        "http_status",
        "final_url",
        "screenshot_path",
        "visual_similarity",
        "nlp_context",
        "nlp_keywords",
        "score_breakdown",
        "last_scored_at",
    }
)

ALLOWED_FINDING_UPDATE_FIELDS: frozenset[str] = frozenset(
    {
        "control",
        "status",
        "score",
        "weight",
        "weight_base",
        "critical",
        "crit_threshold",
        "details",
        "evaluated_at",
    }
)

_RUN_COLUMNS: str = (
    "id, ts, root_domain, target, candidate, technique, variant_kind, "
    "parent_candidate, similarity, risk, risk_class, notes, ascii, is_idn, "
    "cluster, label, source_mode, http_status, final_url, screenshot_path, "
    "visual_similarity, nlp_context, nlp_keywords, score_breakdown, "
    "last_scored_at, created_at"
)

_FINDING_COLUMNS: str = (
    "id, run_id, control, status, score, weight, weight_base, critical, "
    "crit_threshold, details, evaluated_at"
)

QUERIES: dict[str, str] = {
    "create_schema": """
        CREATE TABLE IF NOT EXISTS runs (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            ts                TEXT    NOT NULL,
            root_domain       TEXT,
            target            TEXT    NOT NULL,
            candidate         TEXT    NOT NULL,
            technique         TEXT    NOT NULL,
            variant_kind      TEXT    NOT NULL DEFAULT 'variant',
            parent_candidate  TEXT,
            similarity        REAL    NOT NULL,
            risk              REAL    NOT NULL,
            risk_class        TEXT    NOT NULL,
            notes             TEXT    NOT NULL DEFAULT '[]',
            ascii             TEXT,
            is_idn            INTEGER NOT NULL DEFAULT 0,
            cluster           TEXT,
            label             TEXT,
            source_mode       TEXT    NOT NULL DEFAULT 'offline',
            http_status       INTEGER,
            final_url         TEXT,
            screenshot_path   TEXT,
            visual_similarity REAL,
            nlp_context       TEXT,
            nlp_keywords      TEXT    NOT NULL DEFAULT '[]',
            score_breakdown   TEXT    NOT NULL DEFAULT '{}',
            last_scored_at    TEXT,
            created_at        TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        );

        CREATE TABLE IF NOT EXISTS findings (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id         INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            control        TEXT    NOT NULL,
            status         TEXT    NOT NULL DEFAULT 'ok',
            score          REAL,
            weight         REAL    NOT NULL,
            weight_base    REAL,
            critical       INTEGER NOT NULL DEFAULT 0,
            crit_threshold REAL    NOT NULL DEFAULT 1.0,
            details        TEXT    NOT NULL DEFAULT '{}',
            evaluated_at   TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        );

        CREATE INDEX IF NOT EXISTS idx_runs_root          ON runs(root_domain);
        CREATE INDEX IF NOT EXISTS idx_runs_target        ON runs(target);
        CREATE INDEX IF NOT EXISTS idx_runs_candidate     ON runs(candidate);
        CREATE INDEX IF NOT EXISTS idx_runs_technique     ON runs(technique);
        CREATE INDEX IF NOT EXISTS idx_runs_risk          ON runs(risk DESC);
        CREATE INDEX IF NOT EXISTS idx_runs_similarity    ON runs(similarity DESC);
        CREATE INDEX IF NOT EXISTS idx_runs_ts            ON runs(ts DESC);
        CREATE INDEX IF NOT EXISTS idx_runs_class         ON runs(risk_class);
        CREATE INDEX IF NOT EXISTS idx_runs_cluster       ON runs(cluster);
        CREATE INDEX IF NOT EXISTS idx_runs_label         ON runs(label);
        CREATE INDEX IF NOT EXISTS idx_runs_scored        ON runs(last_scored_at);
        CREATE INDEX IF NOT EXISTS idx_findings_run       ON findings(run_id);
        CREATE INDEX IF NOT EXISTS idx_findings_ctrl      ON findings(control, score);
        CREATE INDEX IF NOT EXISTS idx_findings_status    ON findings(status);
        CREATE INDEX IF NOT EXISTS idx_findings_critical  ON findings(critical);
    """,
    "insert_run": """
        INSERT INTO runs (
            ts, root_domain, target, candidate, technique, variant_kind,
            parent_candidate, similarity, risk, risk_class, notes, ascii,
            is_idn, cluster, label, source_mode, http_status, final_url,
            screenshot_path, visual_similarity, nlp_context, nlp_keywords,
            score_breakdown, last_scored_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """,
    "check_duplicate_run": """
        SELECT 1
        FROM runs
        WHERE target = ?
          AND candidate = ?
          AND technique = ?
          AND COALESCE(cluster, '') = COALESCE(?, '')
        LIMIT 1
    """,
    "select_run_by_id": f"""
        SELECT {_RUN_COLUMNS}
        FROM runs
        WHERE id = ?
    """,
    "select_runs_by_root_domain": f"""
        SELECT {_RUN_COLUMNS}
        FROM runs
        WHERE root_domain = ?
        ORDER BY risk DESC, id DESC
    """,
    "select_runs_by_target": f"""
        SELECT {_RUN_COLUMNS}
        FROM runs
        WHERE target = ?
        ORDER BY risk DESC, id DESC
    """,
    "select_runs_by_candidate": f"""
        SELECT {_RUN_COLUMNS}
        FROM runs
        WHERE candidate = ?
        ORDER BY ts DESC, id DESC
    """,
    "select_runs_by_risk_class": f"""
        SELECT {_RUN_COLUMNS}
        FROM runs
        WHERE risk_class = ?
        ORDER BY risk DESC, id DESC
    """,
    "select_runs_by_technique": f"""
        SELECT {_RUN_COLUMNS}
        FROM runs
        WHERE technique = ?
        ORDER BY similarity DESC, id DESC
    """,
    "select_runs_by_variant_kind": f"""
        SELECT {_RUN_COLUMNS}
        FROM runs
        WHERE variant_kind = ?
        ORDER BY risk DESC, id DESC
    """,
    "select_runs_by_cluster": f"""
        SELECT {_RUN_COLUMNS}
        FROM runs
        WHERE cluster = ?
        ORDER BY risk DESC, id DESC
    """,
    "select_runs_by_label": f"""
        SELECT {_RUN_COLUMNS}
        FROM runs
        WHERE label = ?
        ORDER BY risk DESC, id DESC
    """,
    "select_all_runs": f"""
        SELECT {_RUN_COLUMNS}
        FROM runs
        ORDER BY id DESC
    """,
    "select_runs_unscored": f"""
        SELECT {_RUN_COLUMNS}
        FROM runs
        WHERE last_scored_at IS NULL
        ORDER BY id ASC
    """,
    "summarize_runs": """
        SELECT
            COUNT(*) AS total_runs,
            COUNT(DISTINCT candidate) AS unique_candidates,
            SUM(CASE WHEN is_idn = 1 THEN 1 ELSE 0 END) AS idn_runs,
            SUM(CASE WHEN risk_class = 'high' THEN 1 ELSE 0 END) AS high_risk_runs,
            SUM(CASE WHEN risk_class = 'medium' THEN 1 ELSE 0 END) AS medium_risk_runs,
            SUM(CASE WHEN risk_class = 'low' THEN 1 ELSE 0 END) AS low_risk_runs,
            SUM(CASE WHEN last_scored_at IS NOT NULL THEN 1 ELSE 0 END) AS scored_runs,
            ROUND(AVG(similarity), 4) AS avg_similarity,
            ROUND(AVG(risk), 4) AS avg_risk
        FROM runs
    """,
    "delete_run_by_id": """
        DELETE FROM runs
        WHERE id = ?
    """,
    "insert_finding": """
        INSERT INTO findings (
            run_id, control, status, score, weight, weight_base, critical,
            crit_threshold, details, evaluated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """,
    "delete_findings_by_run": """
        DELETE FROM findings
        WHERE run_id = ?
    """,
    "select_findings_by_run": f"""
        SELECT {_FINDING_COLUMNS}
        FROM findings
        WHERE run_id = ?
        ORDER BY id ASC
    """,
    "select_findings_by_control": f"""
        SELECT {_FINDING_COLUMNS}
        FROM findings
        WHERE control = ?
        ORDER BY score DESC, id ASC
    """,
    "select_all_findings": f"""
        SELECT {_FINDING_COLUMNS}
        FROM findings
        ORDER BY id ASC
    """,
    "delete_finding_by_id": """
        DELETE FROM findings
        WHERE id = ?
    """,
}

_EXPECTED_RUN_COLUMNS: dict[str, str] = {
    "root_domain": "TEXT",
    "variant_kind": "TEXT NOT NULL DEFAULT 'variant'",
    "parent_candidate": "TEXT",
    "source_mode": "TEXT NOT NULL DEFAULT 'offline'",
    "http_status": "INTEGER",
    "final_url": "TEXT",
    "screenshot_path": "TEXT",
    "visual_similarity": "REAL",
    "nlp_context": "TEXT",
    "nlp_keywords": "TEXT NOT NULL DEFAULT '[]'",
    "score_breakdown": "TEXT NOT NULL DEFAULT '{}'",
    "last_scored_at": "TEXT",
}

_EXPECTED_FINDING_COLUMNS: dict[str, str] = {
    "status": "TEXT NOT NULL DEFAULT 'ok'",
    "evaluated_at": "TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
}


"""
Returns the current UTC timestamp formatted as an ISO-8601 string.
Output:
- str: Current UTC timestamp in ISO-8601 format.
"""
def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


"""
Normalizes a domain name string to lowercase without leading or trailing whitespace or trailing dots.
Input:
- domain (str): Raw domain name string to normalize.
Output:
- str: Cleaned and normalized domain string.
"""
def _clean_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


"""
Resolves the fixed internal SQLite database file path for a given root domain.
Input:
- root_domain (str): Target root domain name.
- db_dir (str | Path): Directory storing per-domain SQLite files (default: INTERNAL_DB_DIR).
Output:
- Path: Resolved path to the SQLite database file.
"""
def get_db_path(root_domain: str, db_dir: str | Path = INTERNAL_DB_DIR) -> Path:
    return Path(db_dir) / f"{_clean_domain(root_domain)}.sqlite3"


"""
Opens a SQLite connection configured with Row factory, WAL journaling, busy timeout, and foreign key enforcement.
Input:
- db_path (str | Path): Path to the SQLite database file.
- timeout (float): Busy timeout in seconds when waiting for database locks (default: 30.0).
Output:
- sqlite3.Connection: Configured SQLite database connection.
"""
def open_connection(db_path: str | Path, *, timeout: float = 30.0) -> sqlite3.Connection:
    conn = sqlite3.connect(Path(db_path), timeout=float(timeout))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 30000;")
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


"""
Executes database statements inside an atomic transaction with automatic commit or rollback.
Input:
- conn (sqlite3.Connection): Active SQLite connection to manage within the transaction context.
Output:
- Iterator[sqlite3.Connection]: Yielded SQLite connection wrapped in transaction control.
"""
@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


"""
Serializes list, dictionary, or string values into canonical JSON text with a fallback for None.
Input:
- value (Any): Value to serialize into JSON text.
- fallback (str): Default JSON string returned when value is None.
Output:
- str: JSON-encoded string representation.
"""
def _encode_json_field(value: Any, fallback: str) -> str:
    if value is None:
        return fallback
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False)


"""
Safely decodes a JSON array field into a Python list.
Input:
- raw_value (Any): Raw JSON string, list, or arbitrary value to decode.
Output:
- list[Any]: Decoded list, or an empty list if decoding fails or the value is not a list.
"""
def _decode_json_list(raw_value: Any) -> list[Any]:
    if not raw_value:
        return []
    if isinstance(raw_value, list):
        return raw_value
    if not isinstance(raw_value, str):
        return []
    try:
        parsed = json.loads(raw_value)
    except (json.JSONDecodeError, TypeError):
        return []
    return parsed if isinstance(parsed, list) else []


"""
Safely decodes a JSON object field into a Python dictionary.
Input:
- raw_value (Any): Raw JSON string, dictionary, or arbitrary value to decode.
Output:
- dict[str, Any]: Decoded dictionary, or an empty dictionary if decoding fails or the value is not a dict.
"""
def _decode_json_dict(raw_value: Any) -> dict[str, Any]:
    if not raw_value:
        return {}
    if isinstance(raw_value, dict):
        return raw_value
    if not isinstance(raw_value, str):
        return {}
    try:
        parsed = json.loads(raw_value)
    except (json.JSONDecodeError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


"""
Converts a 'runs' database row into a dictionary with decoded JSON fields.
Input:
- row (sqlite3.Row | None): SQLite row fetched from the 'runs' table, or None.
Output:
- dict[str, Any] | None: Dictionary with decoded 'notes', 'nlp_keywords', and 'score_breakdown', or None.
"""
def _decode_run_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    item = dict(row)
    item["notes"] = _decode_json_list(item.get("notes"))
    item["nlp_keywords"] = _decode_json_list(item.get("nlp_keywords"))
    item["score_breakdown"] = _decode_json_dict(item.get("score_breakdown"))
    return item


"""
Converts a 'findings' database row into a dictionary with a parsed 'details' dictionary.
Input:
- row (sqlite3.Row | None): SQLite row fetched from the 'findings' table, or None.
Output:
- dict[str, Any] | None: Dictionary with decoded 'details', or None.
"""
def _decode_finding_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    item = dict(row)
    item["details"] = _decode_json_dict(item.get("details"))
    return item


"""
Adds any missing columns to an existing SQLite table to support schema migrations.
Input:
- conn (sqlite3.Connection): Active SQLite connection.
- table (str): Target table name to inspect and alter.
- expected_columns (dict[str, str]): Mapping of column names to SQLite column type definitions.
"""
def _ensure_table_columns(
    conn: sqlite3.Connection,
    table: str,
    expected_columns: dict[str, str],
) -> None:
    existing_cols = {
        row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
    }
    for col_name, col_def in expected_columns.items():
        if col_name not in existing_cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def};")


"""
Ensures both 'runs' and 'findings' tables contain all expected schema columns.
Input:
- conn (sqlite3.Connection): Active SQLite connection.
"""
def _ensure_schema_migrations(conn: sqlite3.Connection) -> None:
    _ensure_table_columns(conn, "runs", _EXPECTED_RUN_COLUMNS)
    _ensure_table_columns(conn, "findings", _EXPECTED_FINDING_COLUMNS)


"""
Builds a normalized parameter tuple matching the 'insert_run' prepared query.
Input:
- target (str): Target domain name.
- candidate (str): Generated candidate domain or subdomain.
- technique (str): Generation or discovery technique identifier.
- similarity (float): String similarity score relative to the target domain.
- risk (float): Computed or initial risk score.
- risk_class (str): Risk classification label (e.g., 'high', 'medium', 'low').
- ts (str | None): Optional ISO-8601 timestamp (default: None, uses current UTC time).
- root_domain (str | None): Optional root domain name (default: None).
- variant_kind (str): Kind of candidate entry (default: 'variant').
- parent_candidate (str | None): Optional parent candidate domain for subdomains (default: None).
- notes (list[Any] | str | None): Optional notes list or JSON string (default: None).
- ascii_form (str | None): Optional ASCII/Punycode representation for IDN domains (default: None).
- is_idn (int): Flag indicating whether the candidate is an IDN domain (default: 0).
- cluster (str | None): Optional cluster identifier (default: None).
- label (str | None): Optional classification or grouping label (default: None).
- source_mode (str): Execution mode used to generate the candidate (default: 'offline').
- http_status (int | None): Optional observed HTTP status code (default: None).
- final_url (str | None): Optional resolved final URL after redirects (default: None).
- screenshot_path (str | None): Optional filesystem path to captured screenshot (default: None).
- visual_similarity (float | None): Optional visual similarity score against the root domain (default: None).
- nlp_context (str | None): Optional extracted NLP context phrase (default: None).
- nlp_keywords (list[str] | str | None): Optional extracted NLP keywords list or JSON string (default: None).
- score_breakdown (dict[str, Any] | str | None): Optional score breakdown dict or JSON string (default: None).
- last_scored_at (str | None): Optional ISO-8601 timestamp when scoring was last computed (default: None).
Output:
- tuple[Any, ...]: Ordered parameter tuple ready for 'insert_run' execution.
"""
def _build_run_params(
    *,
    target: str,
    candidate: str,
    technique: str,
    similarity: float,
    risk: float,
    risk_class: str,
    ts: str | None = None,
    root_domain: str | None = None,
    variant_kind: str = "variant",
    parent_candidate: str | None = None,
    notes: list[Any] | str | None = None,
    ascii_form: str | None = None,
    is_idn: int = 0,
    cluster: str | None = None,
    label: str | None = None,
    source_mode: str = "offline",
    http_status: int | None = None,
    final_url: str | None = None,
    screenshot_path: str | None = None,
    visual_similarity: float | None = None,
    nlp_context: str | None = None,
    nlp_keywords: list[str] | str | None = None,
    score_breakdown: dict[str, Any] | str | None = None,
    last_scored_at: str | None = None,
) -> tuple[Any, ...]:
    cleaned_root = _clean_domain(root_domain) if root_domain else None
    cleaned_parent = _clean_domain(parent_candidate) if parent_candidate else None
    return (
        ts if ts is not None else utc_now_iso(),
        cleaned_root,
        _clean_domain(target),
        _clean_domain(candidate),
        technique,
        variant_kind,
        cleaned_parent,
        float(similarity),
        float(risk),
        risk_class,
        _encode_json_field(notes, "[]"),
        ascii_form,
        int(bool(is_idn)),
        cluster,
        label,
        source_mode.strip().lower() if source_mode else "offline",
        int(http_status) if http_status is not None else None,
        final_url,
        screenshot_path,
        float(visual_similarity) if visual_similarity is not None else None,
        nlp_context,
        _encode_json_field(nlp_keywords, "[]"),
        _encode_json_field(score_breakdown, "{}"),
        last_scored_at,
    )


"""
Builds a normalized parameter tuple matching the 'insert_finding' prepared query.
Input:
- run_id (int): Foreign key ID of the parent record in 'runs'.
- item (dict[str, Any]): Dictionary containing check finding attributes.
Output:
- tuple[Any, ...]: Ordered parameter tuple ready for 'insert_finding' execution.
"""
def _build_finding_params(
    run_id: int,
    item: dict[str, Any],
) -> tuple[Any, ...]:
    return (
        int(run_id),
        str(item["control"]),
        str(item.get("status", "ok")),
        float(item["score"]) if item.get("score") is not None else None,
        float(item["weight"]),
        float(item["weight_base"]) if item.get("weight_base") is not None else None,
        int(bool(item.get("critical", 0))),
        float(item.get("crit_threshold", 1.0)),
        _encode_json_field(item.get("details"), "{}"),
        item.get("evaluated_at") or utc_now_iso(),
    )


"""
Compiles and validates a parameterized SQL UPDATE query by primary key 'id' for 'runs' or 'findings'.
Input:
- table (str): Target table name ('runs' or 'findings').
- row_id (int): Primary key ID of the row to update.
- updates (dict[str, Any]): Mapping of column names to new values.
Output:
- tuple[str, list[Any]]: Pair of (SQL UPDATE query string, list of bound parameter values).
"""
def compile_update_query(
    table: str,
    row_id: int,
    updates: dict[str, Any],
) -> tuple[str, list[Any]]:
    if table == "runs":
        allowed = ALLOWED_RUN_UPDATE_FIELDS
    elif table == "findings":
        allowed = ALLOWED_FINDING_UPDATE_FIELDS
    else:
        raise ValueError(f"Unsupported table for update: '{table}'")

    if not updates:
        raise ValueError("No update fields provided.")

    invalid = set(updates) - allowed
    if invalid:
        raise ValueError(f"Disallowed update fields for '{table}': {sorted(invalid)}")

    assignments: list[str] = []
    params: list[Any] = []

    for col, val in updates.items():
        if col in {"notes", "nlp_keywords"}:
            val = _encode_json_field(val, "[]")
        elif col in {"details", "score_breakdown"}:
            val = _encode_json_field(val, "{}")
        elif col in {"root_domain", "target", "candidate", "parent_candidate"} and isinstance(
            val, str
        ):
            val = _clean_domain(val)
        assignments.append(f"{col} = ?")
        params.append(val)

    params.append(row_id)
    sql = f"UPDATE {table} SET {', '.join(assignments)} WHERE id = ?"
    return sql, params


"""
Initializes the per-domain SQLite database, creating tables, indexes, and missing schema columns.
Input:
- root_domain (str): Target root domain name used to derive the database filename.
- db_dir (str | Path): Directory where the SQLite file will be created (default: INTERNAL_DB_DIR).
Output:
- Path: Path to the initialized SQLite database file.
"""
def init_db(
    root_domain: str,
    db_dir: str | Path = INTERNAL_DB_DIR,
) -> Path:
    db_path = get_db_path(root_domain, db_dir=db_dir)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    conn = open_connection(db_path)
    try:
        with transaction(conn):
            conn.executescript(QUERIES["create_schema"])
            _ensure_schema_migrations(conn)
    finally:
        conn.close()

    return db_path


"""
Inserts a single row into the 'runs' table with optional deduplication and returns its new row ID.
Input:
- db_path (str | Path): Path to the SQLite database file.
- target (str): Target domain name.
- candidate (str): Candidate domain or subdomain.
- technique (str): Generation or discovery technique identifier.
- similarity (float): String similarity score relative to the target domain.
- risk (float): Computed or initial risk score.
- risk_class (str): Risk classification label.
- ts (str | None): Optional ISO-8601 timestamp (default: None).
- root_domain (str | None): Optional root domain name (default: None).
- variant_kind (str): Kind of candidate entry (default: 'variant').
- parent_candidate (str | None): Optional parent candidate domain (default: None).
- notes (list[Any] | str | None): Optional notes list or JSON string (default: None).
- ascii_form (str | None): Optional ASCII/Punycode form for IDN domains (default: None).
- is_idn (int): Flag indicating whether the candidate is an IDN domain (default: 0).
- cluster (str | None): Optional cluster identifier (default: None).
- label (str | None): Optional grouping label (default: None).
- source_mode (str): Generation mode ('offline' or 'online', default: 'offline').
- http_status (int | None): Optional HTTP status code (default: None).
- final_url (str | None): Optional resolved final URL (default: None).
- screenshot_path (str | None): Optional path to captured screenshot (default: None).
- visual_similarity (float | None): Optional visual similarity score (default: None).
- nlp_context (str | None): Optional extracted NLP context phrase (default: None).
- nlp_keywords (list[str] | str | None): Optional extracted NLP keywords (default: None).
- score_breakdown (dict[str, Any] | str | None): Optional per-control score breakdown (default: None).
- last_scored_at (str | None): Optional ISO-8601 timestamp of last score calculation (default: None).
- deduplicate (bool): If True, skips insertion when a matching run already exists (default: False).
Output:
- int | None: Newly inserted 'run_id', or None if skipped as a duplicate.
"""
def add_run(
    db_path: str | Path,
    *,
    target: str,
    candidate: str,
    technique: str,
    similarity: float,
    risk: float,
    risk_class: str,
    ts: str | None = None,
    root_domain: str | None = None,
    variant_kind: str = "variant",
    parent_candidate: str | None = None,
    notes: list[Any] | str | None = None,
    ascii_form: str | None = None,
    is_idn: int = 0,
    cluster: str | None = None,
    label: str | None = None,
    source_mode: str = "offline",
    http_status: int | None = None,
    final_url: str | None = None,
    screenshot_path: str | None = None,
    visual_similarity: float | None = None,
    nlp_context: str | None = None,
    nlp_keywords: list[str] | str | None = None,
    score_breakdown: dict[str, Any] | str | None = None,
    last_scored_at: str | None = None,
    deduplicate: bool = False,
) -> int | None:
    params = _build_run_params(
        target=target,
        candidate=candidate,
        technique=technique,
        similarity=similarity,
        risk=risk,
        risk_class=risk_class,
        ts=ts,
        root_domain=root_domain,
        variant_kind=variant_kind,
        parent_candidate=parent_candidate,
        notes=notes,
        ascii_form=ascii_form,
        is_idn=is_idn,
        cluster=cluster,
        label=label,
        source_mode=source_mode,
        http_status=http_status,
        final_url=final_url,
        screenshot_path=screenshot_path,
        visual_similarity=visual_similarity,
        nlp_context=nlp_context,
        nlp_keywords=nlp_keywords,
        score_breakdown=score_breakdown,
        last_scored_at=last_scored_at,
    )

    conn = open_connection(db_path)
    try:
        with transaction(conn):
            if deduplicate:
                exists = conn.execute(
                    QUERIES["check_duplicate_run"],
                    (params[2], params[3], params[4], params[13]),
                ).fetchone()
                if exists is not None:
                    return None
            cursor = conn.execute(QUERIES["insert_run"], params)
            return int(cursor.lastrowid)
    finally:
        conn.close()


"""
Inserts multiple run dictionaries inside a single atomic transaction and returns the inserted row count.
Input:
- db_path (str | Path): Path to the SQLite database file.
- runs (Iterable[dict[str, Any]]): Iterable of dictionaries containing run parameters.
- deduplicate (bool): If True, skips entries that match an existing run in the table (default: True).
Output:
- int: Total number of newly inserted run rows.
"""
def add_runs(
    db_path: str | Path,
    runs: Iterable[dict[str, Any]],
    *,
    deduplicate: bool = True,
) -> int:
    conn = open_connection(db_path)
    inserted = 0
    try:
        with transaction(conn):
            batch: list[tuple[Any, ...]] = []
            for item in runs:
                params = _build_run_params(**item)
                if deduplicate:
                    exists = conn.execute(
                        QUERIES["check_duplicate_run"],
                        (params[2], params[3], params[4], params[13]),
                    ).fetchone()
                    if exists is not None:
                        continue
                batch.append(params)

            if batch:
                conn.executemany(QUERIES["insert_run"], batch)
                inserted = len(batch)
        return inserted
    finally:
        conn.close()


"""
Inserts one or more finding rows linked to a specific run ID.
Input:
- db_path (str | Path): Path to the SQLite database file.
- run_id (int): Parent run ID to associate with the findings.
- findings (Iterable[dict[str, Any]]): Iterable of finding dictionaries to insert.
Output:
- int: Number of inserted finding rows.
"""
def add_findings(
    db_path: str | Path,
    run_id: int,
    findings: Iterable[dict[str, Any]],
) -> int:
    rows = [_build_finding_params(run_id, item) for item in findings]
    if not rows:
        return 0

    conn = open_connection(db_path)
    try:
        with transaction(conn):
            cursor = conn.executemany(QUERIES["insert_finding"], rows)
            return cursor.rowcount
    finally:
        conn.close()


"""
Atomically deletes all existing findings for a run ID and inserts a new set of findings.
Input:
- db_path (str | Path): Path to the SQLite database file.
- run_id (int): Parent run ID whose findings should be replaced.
- findings (Iterable[dict[str, Any]]): Iterable of new finding dictionaries to insert.
Output:
- int: Number of newly inserted finding rows.
"""
def replace_run_findings(
    db_path: str | Path,
    run_id: int,
    findings: Iterable[dict[str, Any]],
) -> int:
    rows = [_build_finding_params(run_id, item) for item in findings]
    conn = open_connection(db_path)
    try:
        with transaction(conn):
            conn.execute(QUERIES["delete_findings_by_run"], (int(run_id),))
            if not rows:
                return 0
            cursor = conn.executemany(QUERIES["insert_finding"], rows)
            return cursor.rowcount
    finally:
        conn.close()


"""
Compiles and executes a validated UPDATE statement on a 'runs' record by primary key ID.
Input:
- db_path (str | Path): Path to the SQLite database file.
- run_id (int): Primary key ID of the run record to update.
- updates (dict[str, Any]): Dictionary of allowed column names and updated values.
Output:
- int: Number of rows modified by the update.
"""
def update_run(db_path: str | Path, run_id: int, updates: dict[str, Any]) -> int:
    sql, params = compile_update_query("runs", run_id, updates)
    conn = open_connection(db_path)
    try:
        with transaction(conn):
            return conn.execute(sql, params).rowcount
    finally:
        conn.close()


"""
Updates the extracted NLP context and keywords fields on a 'runs' record.
Input:
- db_path (str | Path): Path to the SQLite database file.
- run_id (int): Primary key ID of the run record to update.
- context (str | None): Extracted NLP topic/context phrase.
- keywords (list[str] | None): List of extracted NLP keywords.
Output:
- int: Number of rows modified by the update.
"""
def update_run_nlp(
    db_path: str | Path,
    run_id: int,
    *,
    context: str | None,
    keywords: list[str] | None,
) -> int:
    return update_run(
        db_path,
        run_id,
        {
            "nlp_context": context,
            "nlp_keywords": keywords if keywords is not None else [],
        },
    )


"""
Persists the computed aggregate risk score, risk class, score breakdown, and scoring timestamp for a run.
Input:
- db_path (str | Path): Path to the SQLite database file.
- run_id (int): Primary key ID of the run record to update.
- risk (float): Computed total risk score.
- risk_class (str): Risk classification label (e.g., 'high', 'medium', 'low').
- score_breakdown (dict[str, Any] | None): Optional dictionary detailing per-control score contributions (default: None).
- scored_at (str | None): Optional ISO-8601 timestamp string (default: None, uses current UTC time).
Output:
- int: Number of rows modified by the update.
"""
def apply_run_score(
    db_path: str | Path,
    run_id: int,
    *,
    risk: float,
    risk_class: str,
    score_breakdown: dict[str, Any] | None = None,
    scored_at: str | None = None,
) -> int:
    return update_run(
        db_path,
        run_id,
        {
            "risk": round(float(risk), 4),
            "risk_class": risk_class,
            "score_breakdown": score_breakdown if score_breakdown is not None else {},
            "last_scored_at": scored_at if scored_at is not None else utc_now_iso(),
        },
    )


"""
Compiles and executes a validated UPDATE statement on a 'findings' record by primary key ID.
Input:
- db_path (str | Path): Path to the SQLite database file.
- finding_id (int): Primary key ID of the finding record to update.
- updates (dict[str, Any]): Dictionary of allowed finding column names and updated values.
Output:
- int: Number of rows modified by the update.
"""
def update_finding(
    db_path: str | Path,
    finding_id: int,
    updates: dict[str, Any],
) -> int:
    sql, params = compile_update_query("findings", finding_id, updates)
    conn = open_connection(db_path)
    try:
        with transaction(conn):
            return conn.execute(sql, params).rowcount
    finally:
        conn.close()


"""
Fetches a single 'runs' record by primary key ID with decoded JSON fields.
Input:
- db_path (str | Path): Path to the SQLite database file.
- run_id (int): Primary key ID of the run record to retrieve.
Output:
- dict[str, Any] | None: Decoded run dictionary if found, otherwise None.
"""
def get_run(db_path: str | Path, run_id: int) -> dict[str, Any] | None:
    conn = open_connection(db_path)
    try:
        row = conn.execute(QUERIES["select_run_by_id"], (run_id,)).fetchone()
        return _decode_run_row(row)
    finally:
        conn.close()


"""
Fetches 'runs' records matching the specified predefined filter criterion with decoded JSON fields.
Input:
- db_path (str | Path): Path to the SQLite database file.
- root_domain (str | None): Optional root domain filter (default: None).
- target (str | None): Optional target domain filter (default: None).
- candidate (str | None): Optional candidate domain/subdomain filter (default: None).
- risk_class (str | None): Optional risk class filter (default: None).
- technique (str | None): Optional generation technique filter (default: None).
- variant_kind (str | None): Optional variant kind filter (default: None).
- cluster (str | None): Optional cluster filter (default: None).
- label (str | None): Optional label filter (default: None).
- unscored_only (bool): If True, returns only runs where 'last_scored_at' is NULL (default: False).
Output:
- list[dict[str, Any]]: List of matching decoded run dictionaries.
"""
def get_runs(
    db_path: str | Path,
    *,
    root_domain: str | None = None,
    target: str | None = None,
    candidate: str | None = None,
    risk_class: str | None = None,
    technique: str | None = None,
    variant_kind: str | None = None,
    cluster: str | None = None,
    label: str | None = None,
    unscored_only: bool = False,
) -> list[dict[str, Any]]:
    conn = open_connection(db_path)
    try:
        if unscored_only:
            rows = conn.execute(QUERIES["select_runs_unscored"]).fetchall()
        elif root_domain is not None:
            rows = conn.execute(
                QUERIES["select_runs_by_root_domain"], (_clean_domain(root_domain),)
            ).fetchall()
        elif target is not None:
            rows = conn.execute(
                QUERIES["select_runs_by_target"], (_clean_domain(target),)
            ).fetchall()
        elif candidate is not None:
            rows = conn.execute(
                QUERIES["select_runs_by_candidate"], (_clean_domain(candidate),)
            ).fetchall()
        elif risk_class is not None:
            rows = conn.execute(
                QUERIES["select_runs_by_risk_class"], (risk_class,)
            ).fetchall()
        elif technique is not None:
            rows = conn.execute(
                QUERIES["select_runs_by_technique"], (technique,)
            ).fetchall()
        elif variant_kind is not None:
            rows = conn.execute(
                QUERIES["select_runs_by_variant_kind"], (variant_kind,)
            ).fetchall()
        elif cluster is not None:
            rows = conn.execute(
                QUERIES["select_runs_by_cluster"], (cluster,)
            ).fetchall()
        elif label is not None:
            rows = conn.execute(
                QUERIES["select_runs_by_label"], (label,)
            ).fetchall()
        else:
            rows = conn.execute(QUERIES["select_all_runs"]).fetchall()

        return [item for r in rows if (item := _decode_run_row(r)) is not None]
    finally:
        conn.close()


"""
Computes and returns aggregate summary statistics across all records in the 'runs' table.
Input:
- db_path (str | Path): Path to the SQLite database file.
Output:
- dict[str, Any]: Dictionary containing total counts, risk class breakdowns, and average similarity/risk scores.
"""
def summarize_runs(db_path: str | Path) -> dict[str, Any]:
    conn = open_connection(db_path)
    try:
        row = conn.execute(QUERIES["summarize_runs"]).fetchone()
        if row is None:
            return {}
        return dict(row)
    finally:
        conn.close()


"""
Fetches 'findings' records filtered by run ID or control module name with decoded 'details' dictionaries.
Input:
- db_path (str | Path): Path to the SQLite database file.
- run_id (int | None): Optional run ID filter (default: None).
- control (str | None): Optional control module name filter (default: None).
Output:
- list[dict[str, Any]]: List of matching decoded finding dictionaries.
"""
def get_findings(
    db_path: str | Path,
    *,
    run_id: int | None = None,
    control: str | None = None,
) -> list[dict[str, Any]]:
    conn = open_connection(db_path)
    try:
        if run_id is not None:
            rows = conn.execute(
                QUERIES["select_findings_by_run"], (run_id,)
            ).fetchall()
        elif control is not None:
            rows = conn.execute(
                QUERIES["select_findings_by_control"], (control,)
            ).fetchall()
        else:
            rows = conn.execute(QUERIES["select_all_findings"]).fetchall()

        return [item for r in rows if (item := _decode_finding_row(r)) is not None]
    finally:
        conn.close()


"""
Deletes a 'runs' record by primary key ID, cascading deletion to its linked 'findings'.
Input:
- db_path (str | Path): Path to the SQLite database file.
- run_id (int): Primary key ID of the run record to delete.
Output:
- int: Number of deleted run rows.
"""
def delete_run(db_path: str | Path, run_id: int) -> int:
    conn = open_connection(db_path)
    try:
        with transaction(conn):
            return conn.execute(QUERIES["delete_run_by_id"], (run_id,)).rowcount
    finally:
        conn.close()


"""
Deletes a single 'findings' record by primary key ID.
Input:
- db_path (str | Path): Path to the SQLite database file.
- finding_id (int): Primary key ID of the finding record to delete.
Output:
- int: Number of deleted finding rows.
"""
def delete_finding(db_path: str | Path, finding_id: int) -> int:
    conn = open_connection(db_path)
    try:
        with transaction(conn):
            return conn.execute(
                QUERIES["delete_finding_by_id"], (finding_id,)
            ).rowcount
    finally:
        conn.close()