# Homograph Guard

> A modular Python pipeline that discovers look-alike (homograph / typosquatting) domains of a target domain, runs a battery of parallel security checks on each candidate, and ranks them by risk.

Given a root domain (e.g. `example.com`), Homograph Guard:

1. **Enumerates** look-alike candidates using [dnstwist](https://github.com/elceef/dnstwist) (locally) or the dnstwister API.
2. **Stores** every candidate in a per-domain **SQLite archive**.
3. **Probes** each live candidate with eight independent check modules (DNS, TLS certificates, HTTP redirects, WHOIS/RDAP, reputation, visual similarity, page-content NLP, subdomain structure), in parallel.
4. **Scores** each candidate with a weighted aggregation of the check results and classifies it as `low`, `medium` or `high` risk.
5. **Reports** results as a hierarchical terminal table, JSON, or via ad-hoc queries/SQL on the archive.

> **Responsible use.** Several checks contact the candidate domains directly (DNS, HTTP/HTTPS, TLS, headless-browser screenshots) and third-party services (VirusTotal, AbuseIPDB, CT logs, RDAP, ip-api.com). Candidate domains may be malicious. Run the tool from an isolated environment, only against domains you are authorized to assess, and respect the terms of service and rate limits of every external provider.

---

## Table of contents

- [Features](#features)
- [How it works](#how-it-works)
- [Project structure](#project-structure)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [CLI reference](#cli-reference)
- [Check modules](#check-modules)
- [Scoring model](#scoring-model)
- [Archive schema](#archive-schema)
- [Querying results](#querying-results)
- [Output example](#output-example)
- [Extending the pipeline](#extending-the-pipeline)
- [Known limitations](#known-limitations)

---

## Features

- **Candidate generation** with all dnstwist fuzzers (`addition`, `bitsquatting`, `cyrillic`, `homoglyph`, `hyphenation`, `insertion`, `omission`, `repetition`, `replacement`, `subdomain`, `transposition`, `vowel-swap`), offline or through the dnstwister API.
- **Eight pluggable check modules** running concurrently on a thread pool, each returning a normalized `CheckResult`.
- **Fault-tolerant scoring**: failed, skipped or degraded checks are down-weighted or excluded instead of corrupting the score; exceptions are converted to structured `error` results.
- **Critical-control boost**: a single critical finding can immediately push a candidate to `high`.
- **Online / offline operation** with thread-safe in-memory caches (default TTL 15 min).
- **Liveness pre-filter**: expensive checks run only on candidates that resolve in DNS and answer over HTTP(S).
- **Local LLM** (GGUF through `llama.cpp`) for page-context and keyword extraction; no data is sent to external AI services.
- **Persistent SQLite archive** per root domain (WAL mode, indexed, auto-migrating schema) with a built-in query CLI and guarded custom SQL.

---

## How it works

```mermaid
flowchart TD
    A[CLI args<br/>parser.py] --> B[Init SQLite archive<br/>init_archive.py]
    B --> C{--query-only?}
    C -- yes --> Q[Query / inspect<br/>query_filter.py]
    C -- no --> D[Load NLP model<br/>load_nlp.py]
    D --> E[Populate archive with variants<br/>populate_archive.py]
    E --> F[Select target runs]
    F --> G[Liveness filter<br/>DNS + HTTP/HTTPS]
    G --> H[Run check modules in parallel<br/>checks_tasks/*]
    H --> I[EntryScoreCalculatorThread<br/>score_calculator.py]
    I --> J[(findings + runs.risk / risk_class)]
    J --> K[Unified risk table / JSON / query output]
```

Pipeline stages, as orchestrated by `main.py`:

| # | Stage | Module | Can be skipped with |
|---|-------|--------|---------------------|
| 1 | Initialize the per-domain SQLite archive | `init_archive.py` | – |
| 2 | Load the local GGUF NLP model (only if `check_NLP` is enabled) | `load_nlp.py` | `--skip-check-modules check_NLP` |
| 3 | Generate look-alike candidates and insert them as `runs` | `populate_archive.py` | `--skip-populate` |
| 4 | Select the runs to analyze (all, unscored only, or filtered) | `main.py` | – |
| 5 | Pre-filter candidates by DNS existence / HTTP reachability | `main.py` | – |
| 6 | Execute the enabled checks concurrently for each run | `checks_tasks/` | `--skip-checks` |
| 7 | Collect results, compute the risk score, persist findings | `score_calculator.py` | `--skip-scoring` |
| 8 | Print the hierarchical risk table or run a query | `main.py`, `query_filter.py` | `--no-summary` |

Candidates that fail the liveness filter are not discarded: they still receive the purely structural `subdomain_check`, so every row in the archive gets a score.

---

## Project structure

```
.
├── main.py                  # Pipeline orchestrator and CLI entry point
├── parser.py                # Argument parsing and ParsedConfig dataclass
├── init_archive.py          # SQLite schema, migrations, CRUD helpers
├── populate_archive.py      # Variant enumeration (dnstwist / dnstwister API)
├── score_calculator.py      # CheckResult model + risk aggregation thread
├── query_filter.py          # Query CLI and guarded custom SQL
├── load_nlp.py              # llama.cpp loader + HTML text/keyword extraction
├── requirements.txt
├── checks_tasks/            # Check modules (one file per control)
│   ├── cert_check.py
│   ├── check_NLP.py
│   ├── Connections_check.py
│   ├── DNS_check.py
│   ├── pillow_check.py
│   ├── subdomain_check.py
│   ├── Virustotal_IPDBAbuse.py
│   └── Whois_RDAP.py
├── model/                   # GGUF model goes here (not tracked)
├── Screen/                  # Screenshots captured by pillow_check (generated)
└── .archive/                # <domain>.sqlite3 archives (generated)
```

> The check modules import `score_calculator` and `init_archive` as top-level modules, so always run the tool from the repository root.

---

## Requirements

- **Python 3.14+**
- Python packages from `requirements.txt` (`dnstwist`, `dnspython`, `beautifulsoup4`, `llama_cpp_python`, `pillow`, …).
- A **GGUF language model** for the NLP check. The default path is:
  `model/Qwen2.5-1.5B-Instruct-Q3_K_L.gguf`
- *(Optional, for live screenshots)* **Selenium**, **Google Chrome** and a matching **ChromeDriver**. `selenium` is imported lazily and is **not** listed in `requirements.txt`.
- *(Optional)* API keys for **VirusTotal** and **AbuseIPDB** to enable the corresponding reputation signals.
- Outbound network access when running in online mode.

---

## Installation

```bash
git clone https://github.com/acolmiztly/Homograph-Guard.git
cd Homograph-Guard

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

pip install -r requirements.txt
pip install selenium               # optional: live screenshots for pillow_check
```

Download the NLP model and place it in `model/`:

```bash
mkdir -p model
# Put Qwen2.5-1.5B-Instruct-Q3_K_L.gguf (or another GGUF chat model) in ./model
```

Optionally export your API keys (or pass them with `--vt-api-key` / `--abuseipdb-api-key`):

```bash
export VT_API_KEY="..."
export ABUSEIPDB_API_KEY="..."
```

> `llama_cpp_python` compiles `llama.cpp` during installation and requires a C/C++ toolchain and CMake.

---

## Quick start

Full analysis of a domain with the defaults (offline variant generation, online checks, 8 workers):

```bash
python main.py -d example.com
```

Provide a reference description of the legitimate site to improve the NLP comparison:

```bash
python main.py -d example.com \
  --root-context "online bank offering personal and business accounts" \
  --root-keywords "bank,account,loan,mortgage,card"
```

Run only some check modules:

```bash
python main.py -d example.com --checks DNS_check,cert_check,WHOIS_RDAP
```

Fully offline checks (no network calls from the check modules; cached data only):

```bash
python main.py -d example.com --mode offline --no-checks-online
```

Re-score only the runs that have not been scored yet:

```bash
python main.py -d example.com --skip-populate --unscored
```

Inspect an existing archive without touching it:

```bash
python main.py -d example.com --query-only --summary
python main.py -d example.com --query-only --runs --risk-class high --format json
```

---

## CLI reference

All options are defined in `parser.py`. Run `python main.py --help` for the authoritative list.

### Target & archive

| Option | Default | Description |
|--------|---------|-------------|
| `-d`, `--domain` | – | Root domain to analyze. |
| `--db` | – | Explicit path to a SQLite archive file (overrides `--db-dir` naming). |
| `--db-dir` | `./.archive` | Directory containing per-domain archives (`<domain>.sqlite3`). |
| `--log-level` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`. |

Either `--domain` or `--db` is required for analysis runs.

### Execution stages

| Option | Description |
|--------|-------------|
| `--skip-populate` | Do not enumerate variants; reuse the existing archive. |
| `--skip-checks` | Do not run the check modules. |
| `--skip-scoring` | Do not compute/update scores. |
| `--query-only` | Only run query/inspection commands; nothing is modified. |
| `--unscored` | Process/filter only runs whose `last_scored_at` is `NULL`. |

### Archive population

| Option | Default | Description |
|--------|---------|-------------|
| `--mode {offline,online}` | `offline` | `offline`: local dnstwist. `online`: dnstwister HTTP API. |
| `--fuzzers` | all | Comma-separated list of dnstwist fuzzers. |
| `--min-similarity` | `0.85` | Minimum string similarity `[0.0–1.0]` for a variant to be kept. |
| `--include-idn` / `--no-include-idn` | enabled | Include or drop IDN/Punycode variants. |
| `--deduplicate` / `--no-deduplicate` | enabled | Skip rows already present in the archive. |
| `--populate-timeout` | `10.0` | Network timeout (s) for enumeration. Capped at 3 s in `offline` mode. |
| `--passive-variant-subdomains`, `--passive-subdomains-min-similarity` | enabled / `0.0` | Accepted for compatibility; currently not used by the enumeration stage (see [limitations](#known-limitations)). |

### Parallel check runner

| Option | Default | Description |
|--------|---------|-------------|
| `-w`, `--workers` | `8` | Worker threads shared by checks and liveness probes. |
| `--checks` | all | Comma-separated modules to run (case-insensitive). |
| `--skip-check-modules` | – | Comma-separated modules to exclude. |
| `--checks-online` / `--no-checks-online` | online | Enable/disable live network access in network-capable checks. If not overridden, `--mode` decides. |
| `--timeout` | `6.0` | Default per-check timeout (s). |
| `--cache` / `--no-cache` | enabled | In-memory, thread-safe caches shared across checks. |
| `--only-existing` | on | In online mode, run full checks only on candidates that resolve in DNS. |
| `--only-reachable` | on | In online mode, run full checks only on candidates reachable over HTTP(S). |

Valid module names: `cert_check`, `check_NLP`, `Connections_check`, `DNS_check`, `pillow_check`, `subdomain_check`, `WHOIS_RDAP`, `Virustotal.IPDBAbuse`.

### Check module parameters

| Option | Default | Used by | Description |
|--------|---------|---------|-------------|
| `--root-context` | `""` | `check_NLP` | Short description of the legitimate site. If empty, it is derived from the root domain's homepage. |
| `--root-keywords` | – | `check_NLP` | Comma-separated reference keywords. |
| `--nlp-max-chars` | `4000` | `check_NLP` | Max characters of page text sent to the model. |
| `--nlp-max-keywords` | `10` | `check_NLP` | Max keywords extracted per page. |
| `--dns-record-types` | `A,AAAA,MX,NS,TXT,CNAME,SOA` | `DNS_check` | Record types to query. |
| `--dns-nameservers` | system | `DNS_check` | Custom resolver IPs. |
| `--cert-port` | `443` | `cert_check` | TLS port to inspect. |
| `--verify-tls` | off | `Connections_check`, `check_NLP`, liveness | Enforce TLS verification (disabled by default so that self-signed phishing hosts can still be inspected). |
| `--max-redirects` | `8` | `Connections_check` | Max redirect hops. |
| `--screen-dir` | `./Screen` | `pillow_check` | Screenshot directory. |
| `--compare-size` | `640x360` | `pillow_check` | Normalization size for image comparison. |
| `--root-screenshot` | – | `pillow_check` | Explicit reference screenshot for the root domain. |
| `--allow-fallback-render` | off | `pillow_check` | Render a synthetic placeholder if no live screenshot can be taken (result is marked `degraded`). |
| `--vt-api-key` | `$VT_API_KEY` | `Virustotal.IPDBAbuse` | VirusTotal API v3 key. |
| `--abuseipdb-api-key` | `$ABUSEIPDB_API_KEY` | `Virustotal.IPDBAbuse` | AbuseIPDB API v2 key. |
| `--abuse-max-age-days` | `90` | `Virustotal.IPDBAbuse` | AbuseIPDB look-back window. |
| `--max-ips` | `5` | `Virustotal.IPDBAbuse` | Max IPs checked per candidate. |
| `--resolve-ips` / `--no-resolve-ips` | enabled | `Virustotal.IPDBAbuse` | Resolve candidate IPs automatically. |

### Score calculator

| Option | Default | Description |
|--------|---------|-------------|
| `--similarity-weight` | `0.0` | Weight used to blend the string similarity into the final risk. |
| `--critical-boost` | `0.15` | Risk added per critical control (total boost capped at `+0.25`). |
| `--high-threshold` | `0.75` | Minimum risk for the `high` class. |
| `--medium-threshold` | `0.40` | Minimum risk for the `medium` class. |
| `--replace-existing-findings` / `--no-replace-existing-findings` | enabled | Replace previous findings of a run before inserting new ones. |
| `--score-poll-timeout` | `0.25` | Queue poll timeout (s) of the scoring thread. |

Thresholds must satisfy `0 ≤ medium ≤ high ≤ 1`.

### Query & reporting

| Option | Description |
|--------|-------------|
| `--format {table,json}` | Output format (default `table`). |
| `--limit N` | Max rows for list queries (default `50`, `-1` = unlimited). |
| `--summary` | Aggregate archive summary. |
| `--no-summary` | Suppress the unified risk table printed at the end of a run. |
| `--runs`, `--list-runs` | List/filter rows from `runs`. |
| `--run-id ID` | Show one run and its findings. |
| `--findings`, `--findings-run-id ID` | List/filter rows from `findings`. |
| `--target`, `--candidate`, `--risk-class`, `--min-risk`, `--technique`, `--cluster`, `--label`, `--variant-kind` | Filters on `runs`. |
| `--control NAME`, `--critical-only` | Filters on `findings`. |
| `--sql QUERY`, `--params JSON`, `--allow-write` | Custom SQL with positional (JSON array) or named (JSON object) parameters. |

When a query flag is combined with `--domain`, `main.py` runs the analysis first and then the query. Use `--query-only` (or `--skip-populate` with no `--domain/--db`) to query without analyzing.

`query_filter.py` can also be used standalone:

```bash
python query_filter.py --domain example.com --runs --min-risk 0.6
```

---

## Check modules

Every module lives in `checks_tasks/`, exposes a `run_*_check()` function and a callable `*CheckTask` class, and returns a `CheckResult` with a risk `score` in `[0, 1]` (higher = more suspicious), a `weight`, a `critical` flag and a `details` payload.

| Control | Label | Base weight | Critical at | Network |
|---------|-------|:-----------:|:-----------:|:-------:|
| `Virustotal.IPDBAbuse` | VT/IP | 1.35 | ≥ 0.70 | yes |
| `check_NLP` | NLP | 1.25 | ≥ 0.85 | yes |
| `pillow_check` | IMG | 1.25 | ≥ 0.85 | yes |
| `WHOIS_RDAP` | WHOIS | 1.20 | ≥ 0.85 | yes |
| `cert_check` | CERT | 1.15 | ≥ 0.85 | yes |
| `Connections_check` | CONN | 1.15 | ≥ 0.85 | yes |
| `DNS_check` | DNS | 1.15 | ≥ 0.85 | yes |
| `subdomain_check` | SUB | 1.00 | ≥ 0.85 | DNS only |

The *effective* weight of a result can be lower than the base weight when the data is partial (see each module below).

### `cert_check` — TLS / X.509 certificates

Connects to the candidate on `--cert-port`, parses the certificate and optionally queries Certificate Transparency logs (ctlogs.dev, crt.sh) with per-source circuit breakers.

| Factor | Score |
|--------|------:|
| Self-signed certificate | +0.45 |
| Expired certificate | +0.25 |
| Hostname not in SAN/CN | +0.20 |
| Certificate age ≤ 7 d / ≤ 30 d / ≤ 90 d | +0.40 / +0.25 / +0.10 |
| Validity window ≤ 30 d | +0.10 |
| Same issuer as the root domain | +0.10 |

Weight: full, or ×0.25 (`degraded`) when the certificate has no usable fields.

### `check_NLP` — page content similarity

Fetches the candidate homepage, extracts visible text with BeautifulSoup and asks the local LLM for a short *context* and a list of *keywords*, then compares them with the root domain's reference.

- Context similarity: `0.55 × sequence ratio + 0.45 × token Jaccard`
- Keyword similarity: `0.65 × term Jaccard + 0.35 × token Jaccard`
- Combined score: `0.55 × context + 0.45 × keywords`

Weight: ×1.0 with both references, ×0.75 with only one, ×0.5 with none (`degraded`). The check is `skipped` if no model is loaded, the page is blocked/unreachable (HTTP 401/403/404/410/429/5xx) or no text can be extracted. The extracted context and keywords are saved on the run (`nlp_context`, `nlp_keywords`).

### `Connections_check` — HTTP/HTTPS and redirect chain

Follows redirects manually (hop by hop) over `https` then `http`.

| Factor | Score |
|--------|------:|
| Live HTTP endpoint | +0.20 |
| Redirect loop / ≥ 4 hops / ≥ 2 hops / 1 hop | +0.30 / +0.25 / +0.15 / +0.05 |
| Redirects to the root domain | +0.25 |
| Redirects to an external domain | +0.20 |
| Latency ≥ 3 s | +0.05 |

An unreachable host scores `0.0` with `degraded` status and ×0.35 weight. Persists `http_status` and `final_url` on the run.

### `DNS_check` — DNS posture

Queries the configured record types (dnspython when available, `socket` fallback otherwise) plus DMARC.

| Factor | Score |
|--------|------:|
| Active resolution (A/AAAA/CNAME) | +0.35 |
| MX records present | +0.20 |
| MX without SPF / without DMARC | +0.10 / +0.10 |
| Active but no DMARC (no MX) | +0.05 |
| DMAC token observed | +0.10 |
| CNAME without NS | +0.05 |
| Shares IP addresses with the root domain | +0.10 |

Weight: ×1.0 if active, ×0.5 if not, ×0.35 (`degraded`) if every query failed.

### `pillow_check` — visual similarity

Captures screenshots of the root and the candidate with headless Chrome (Selenium) into `Screen/`, converts both to grayscale, resizes them to `--compare-size` and computes `1 − mean absolute pixel difference / 255`. The risk score is the visual similarity itself (identical pages → `1.0`).

Weight: ×1.0, or ×0.5 (`degraded`) if a placeholder image was rendered. The check is skipped when no screenshot can be taken and `--allow-fallback-render` is off. Persists `screenshot_path` and `visual_similarity`.

### `subdomain_check` — structural analysis and wordlist enumeration

Analyzes the candidate's labels and, by default, resolves a built-in wordlist of 39 common prefixes (`www`, `mail`, `login`, `vpn`, …) with wildcard-DNS filtering.

| Factor | Score |
|--------|------:|
| Split-label pattern (e.g. `g.oogle.com`) | +0.35 |
| IDN / Punycode label | +0.25 |
| Label similarity to the root ≥ 0.75 / ≥ 0.50 | +0.20 / +0.10 |
| Nesting depth +2 or more / +1 | +0.10 / +0.05 |
| Hyphenated label | +0.05 |
| Passive child of a variant | +0.05 |
| Active sensitive subdomains (`login`, `auth`, `sso`, `admin`, `pay`, `billing`, `webmail`, `vpn`, …) | +0.15 |
| Other active common subdomains | +0.05 |

The root domain itself always scores `0.0`.

### `WHOIS_RDAP` — registration data

Resolves the RDAP server through the IANA bootstrap (with a dedicated Verisign endpoint for `.com`) and evaluates the registrable domain.

| Factor | Score |
|--------|------:|
| Registered ≤ 30 d / ≤ 90 d / ≤ 365 d | +0.65 / +0.45 / +0.20 |
| Much younger than the root (< 25 % of its age) | +0.15 |
| Missing or hold-type EPP status (`clientHold`, `serverHold`, `pendingDelete`, `redemptionPeriod`) | +0.15 |
| Expires within 30 d | +0.10 |

Weight: ×1.05 for `.com`, ×1.0 otherwise, ×0.5 (`degraded`) when no registration date is available.

### `Virustotal.IPDBAbuse` — reputation

Combines up to four signals into a weighted average:

| Signal | Signal weight | Requires |
|--------|:------------:|----------|
| VirusTotal domain verdict | 1.00 | `VT_API_KEY` |
| AbuseIPDB confidence (max over IPs, whitelisted IPs ignored) | 0.85 | `ABUSEIPDB_API_KEY` |
| Public RDAP (`rdap.org`) registration / hold status | 0.45 | – |
| ip-api.com ASN/geo context (informational, score 0) | 0.35 | – |

The effective weight scales with signal coverage (`total / 1.85`, clamped to `[0.35, 1.0]`). Without API keys the module still works with the public signals, with a lower weight. In offline mode it returns `skipped` unless cached data exists.

---

## Scoring model

Implemented in `score_calculator.compute_entry_score`.

1. A result is **usable** if its status is `ok`, `degraded` or `partial`, it has a finite score and a positive weight. Other results (`skipped`, `error`) contribute nothing.
2. Weighted average of the usable scores:

   ```
   checks_risk = Σ(score_i × weight_i) / Σ(weight_i)
   ```

3. Optionally blend the string similarity (`--similarity-weight`, default 0 → disabled).
4. Add the **critical boost**: `min(0.25, n_critical × critical_boost)`.
5. Clamp to `[0, 1]`, round to 4 decimals, and classify:

   | Class | Condition |
   |-------|-----------|
   | `high` | any critical control **or** risk ≥ `--high-threshold` (0.75) |
   | `medium` | risk ≥ `--medium-threshold` (0.40) |
   | `low` | otherwise |

A control becomes **critical** when its score reaches its own `crit_threshold` (see the [table](#check-modules)). The per-control contribution, weights, critical controls and thresholds are stored as JSON in `runs.score_breakdown`.

Each run is scored by a dedicated `EntryScoreCalculatorThread` that receives results from the worker pool through a queue as soon as they are ready, so scoring overlaps with check execution.

---

## Archive schema

One SQLite file per root domain at `.archive/<domain>.sqlite3` (WAL journaling, foreign keys enabled, schema auto-migrated on open).

### `runs` — one row per candidate domain

| Column | Description |
|--------|-------------|
| `id`, `ts`, `created_at` | Primary key and timestamps. |
| `root_domain`, `target`, `candidate` | Analyzed root, source target, candidate domain. |
| `technique` | Generating fuzzer (e.g. `homoglyph`). |
| `variant_kind`, `parent_candidate`, `cluster`, `label` | Lineage and grouping metadata. |
| `similarity` | String similarity to the target `[0–1]`. |
| `risk`, `risk_class` | Final score and class (`low`/`medium`/`high`). Before scoring, they are initialized from the similarity (≥ 0.8 high, ≥ 0.5 medium). |
| `notes`, `nlp_keywords`, `score_breakdown` | JSON fields. |
| `ascii`, `is_idn` | Punycode form and IDN flag. |
| `source_mode` | `offline` or `online` enumeration. |
| `http_status`, `final_url` | Written by `Connections_check`. |
| `screenshot_path`, `visual_similarity` | Written by `pillow_check`. |
| `nlp_context` | Written by `check_NLP`. |
| `last_scored_at` | `NULL` until the run is scored. |

### `findings` — one row per check result

| Column | Description |
|--------|-------------|
| `id`, `run_id` | Primary key and FK to `runs(id)` (`ON DELETE CASCADE`). |
| `control` | Check module name. |
| `status` | `ok`, `degraded`, `partial`, `skipped`, `error`. |
| `score`, `weight`, `weight_base` | Risk score and weights. |
| `critical`, `crit_threshold` | Critical flag and its threshold. |
| `details` | JSON diagnostic payload (factors, raw data, errors). |
| `evaluated_at` | UTC timestamp. |

---

## Querying results

```bash
# Archive summary
python main.py -d example.com --query-only --summary

# High-risk candidates as JSON
python main.py -d example.com --query-only --runs --risk-class high --format json

# One run with all its findings
python main.py -d example.com --query-only --run-id 42

# Critical findings of a single control
python main.py -d example.com --query-only --findings --control cert_check --critical-only

# Custom (read-only) SQL with bind parameters
python main.py -d example.com --query-only \
  --sql "SELECT candidate, risk FROM runs WHERE risk >= ? ORDER BY risk DESC" \
  --params '[0.6]'
```

Write and DDL statements (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, `ATTACH`, `VACUUM`, …) are **blocked by default**; pass `--allow-write` to run them.

---

## Output example

At the end of a run the tool prints a hierarchical table with the root domain first, followed by candidates sorted by risk, with their subdomains nested underneath. Each column is the score of one control (`skip` = skipped, `err` = error, `-` = not available):

```
DOMINIO / SOTTODOMINIO       | CERT | NLP  | CONN | DNS  | IMG  | SUB  | WHOIS | VT/IP |   RISK | CLASS
-----------------------------------------------------------------------------------------------------
examplé.com                  | 0.45 | 0.62 | 0.45 | 0.55 | 0.81 | 0.35 |  0.65 |  0.00 | 0.9000 | high
  └─ login.examplé.com       | 0.25 | skip | 0.20 | 0.35 | skip | 0.20 |  0.65 |  0.00 | 0.8000 | high
examp1e.com                  | 0.10 | 0.12 | 0.20 | 0.35 | 0.20 | 0.10 |  0.20 |  0.00 | 0.2000 | low
```

*(Illustrative values. Table headings and some messages are currently in Italian.)*

---

## Extending the pipeline

To add a new check:

1. Create `checks_tasks/my_check.py` with a `CONTROL_NAME`, a `DEFAULT_WEIGHT_BASE`, a `DEFAULT_CRIT_THRESHOLD` and a callable task:

   ```python
   from dataclasses import dataclass
   from typing import Any

   from score_calculator import CheckResult

   CONTROL_NAME = "my_check"
   DEFAULT_WEIGHT_BASE = 1.0
   DEFAULT_CRIT_THRESHOLD = 0.85


   @dataclass
   class MyCheckTask:
       weight_base: float = DEFAULT_WEIGHT_BASE
       crit_threshold: float = DEFAULT_CRIT_THRESHOLD

       def __call__(self, entry: dict[str, Any]) -> CheckResult:
           candidate = entry["candidate"]
           score = 0.0  # compute a risk score in [0, 1]
           return CheckResult(
               control=CONTROL_NAME,
               status="ok",          # ok | degraded | partial | skipped | error
               score=score,
               weight=self.weight_base,
               weight_base=self.weight_base,
               critical=score >= self.crit_threshold,
               crit_threshold=self.crit_threshold,
               details={"candidate": candidate},
           )
   ```

2. Register the module name in `ALL_CHECK_MODULES` (`parser.py`).
3. Instantiate it in `_build_check_callables()` and, optionally, add a short label to `_CONTROL_LABELS` (`main.py`).
4. Add any new CLI flags to `build_parser()` / `ParsedConfig`.

Guidelines: return `skipped` with `weight=0.0` when a check cannot run, use `degraded` with a reduced weight for partial data, never raise for expected failures (unexpected exceptions are caught by the runner and stored as `error`), and keep tasks thread-safe.

---

## Known limitations

- **Passive subdomain enumeration is not active.** `--passive-variant-subdomains` and `--passive-subdomains-min-similarity` are parsed and forwarded, but `populate_domain_archive()` currently ignores them; only the dnstwist variants are inserted.
- **`--only-existing` and `--only-reachable` cannot be turned off from the CLI.** They are `store_true` flags with `default=True`. The liveness pre-filter is therefore always applied in online mode.
- **`--checks-online` is always set.** Its default is `True`, so `--mode` never selects the check mode implicitly; use `--no-checks-online` for offline checks.
- **`subdomain_check` performs DNS lookups even in offline mode** (wordlist enumeration is enabled by default and the check also runs on candidates that failed the liveness filter).
- **TLS verification is disabled by default** (`--verify-tls` to enable) so that hosts with invalid certificates can be analyzed. The certificates are inspected, not trusted.
- **`selenium` is not in `requirements.txt`.** Without it (or without Chrome/ChromeDriver) `pillow_check` is skipped unless `--allow-fallback-render` is set.
- **User-facing messages are partly in Italian** (table headings, some error messages).
- The NLP check depends on the quality of a small quantized model (1.5B parameters by default); treat its output as a hint, not as ground truth.
- Scores are heuristics. A `high` class means "worth investigating", not proof of malicious intent.

---

## License

Licensed under the GNU General Public License v3.0
