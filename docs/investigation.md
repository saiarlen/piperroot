# Investigation guide

[Quick start](../README.md) · [Build and test](development.md)

## Choose a scope

The terminal app starts with a choice between Dry Scan and Full Scan. Dry Scan previews Nginx sites and log availability. Full Scan checks configured site logs and site files, standard MySQL or MariaDB logs, and running processes. It can read selected site paths on a separate local `/home` filesystem. Unavailable or unsupported paths appear in the coverage report.

For system-wide collection, use `./piperroot advanced plan --live --mode full` to inspect the paths and `advanced collect --live --mode full --output DIR` to collect them. That workflow includes system locations beyond the site scan.

| Option | Effect |
| --- | --- |
| `--root DIR` | Analyze a staged directory. Omit this option for the live Linux scan. |
| `--output DIR` | Store runs in a private directory outside the source tree and web roots. Its parent must exist. |
| `--host NAME` | Set a distinct host label. Use one per server for cross-server work. |
| `--timezone ZONE` | Interpret records without an offset, for example `Asia/Kolkata`. The default is UTC. |
| `--baseline PATH` | Compare against an independent trusted tree, case or checksum manifest. |
| `--config FILE` | Override settings with a JSON file. Unknown keys cause an error. |

The [embedded defaults](../configs/default.json) allow 30 minutes for live collection, 500,000 entries, 512 MiB per source and 4 GiB of acquired content. The disk reserve is 1 GiB for evidence collection and 128 MiB for guided scans. A guided Full Scan caps its temporary index at 64 MiB or less, depending on available disk and memory. It saves findings and coverage from each batch, reuses the index for the next records, and combines the batches into one report. If report storage runs short, it marks the scan incomplete and writes reports from the saved batches. The timeline is grouped by batch. Correlation carries up to 256 recent events between batches, so it can miss relationships farther apart. A scan with an explicit baseline uses the whole-case comparison and can return a partial report at the index limit. Sources that exceed the available working space appear in the coverage report.

Supplying `Paths` replaces the default path list. Use paths relative to the source root. `Exclude` applies to parent directories and archive members. Excluding a member from analysis does not remove its bytes from a captured archive.

For a narrow file-only collection, adapt [the CloudPanel example](../configs/cloudpanel-demo.json) to the actual log paths. `LiveFilesOnly` omits process and socket snapshots. `ExactFiles` rejects directories. The example includes synthetic export paths that must be replaced or removed.

## Interpret a finding

1. Check `investigation-gaps.csv` for missing sources, unparsed records and assumed times. A default path can be absent simply because the corresponding software is not installed.
2. In `all-findings.csv`, use the application, rule, source, line and event ID to locate the observation. Review confidence and possible alternative explanations.
3. Compare the timeline with application, web, SSH and database records. Check that the clock and identifier refer to the same request. A shared address alone is weak evidence.
4. Check the underlying evidence before acting. Preserve the original run and work on a separate copy.

### Database visibility

The default scan reads available logs. It does not automatically query live databases or copy live database storage directories. PostgreSQL, MySQL and MariaDB catalog collection requires explicit authorization through `advanced collect --live` with `--db-engine`, `--db-user`, `--db-name` and `--db-socket`. Use an approved local Unix socket and a least-privileged account. Docker socket inventory is also opt-in.

| Evidence | What it can establish |
| --- | --- |
| Web request containing SQL syntax | A possible injection attempt. Check the application and database logs for execution. |
| PostgreSQL CSV or JSON, MySQL or MariaDB general, slow or audit logs | Statement, session, timing or failure evidence, depending on what the server recorded. Parse and bind messages alone do not establish execution. |
| Affected rows and table size before the statement | Better evidence of full-table impact. SQL text alone can miss predicates that match every row in a particular dataset. Check rollback and commit records separately. |
| MongoDB structured diagnostics | Reported operations and document counters. Command summaries are separate from individual writes. |

PostgreSQL change analysis uses supported logical exports. Native physical WAL decoding is unavailable. The built-in rules and [restricted Sigma example](../rules/worker.sigma.json) do not provide full Sigma or YARA-X compatibility.

## Preserve and verify a run

Guided Full Scan saves the site report, findings, related timeline entries, and scan metadata. The `open` command checks the saved report files against the local `.complete` checksum file. Anyone able to replace both the files and their checksums could defeat that check.

Staged and explicitly configured evidence scans also save a `raw/` case. It contains `case.json`, the collected objects, a manifest, and the `analysis/` directory. Keep them together for evidence verification and cross-server correlation.

Retain SHA-256 digests separately when the evidence is first collected. In a controlled review environment, set `RUN` to the saved run directory, and supply the original digests of `raw/case.json` and `raw/analysis/complete.json` as `CASE_PIN` and `ANALYSIS_PIN`.

```sh
./piperroot advanced verify --case "$RUN/raw" --pin "$CASE_PIN"
./piperroot advanced coverage --case "$RUN/raw" --pin "$CASE_PIN" \
  --analysis-pin "$ANALYSIS_PIN" --gaps
./piperroot advanced findings --case "$RUN/raw" --pin "$CASE_PIN" \
  --analysis-pin "$ANALYSIS_PIN" --severity HIGH --limit 20
```

If a scan was interrupted, preserve the incomplete directory first. `advanced recover --case DIR` can seal completed entries from an interrupted, unsealed acquisition. Recovery leaves the case marked partial.

## Correlate multiple servers

Run a separate investigation on each host. Bring the saved cases and their independently retained digests to one trusted analysis machine. Correlation works on local copies from 2 to 32 distinct hosts.

Create a private `sources.json` outside the repository. Replace each example path and digest with the corresponding real value. Each digest must contain 64 hexadecimal characters.

```json
[
  {
    "Case": "/cases/web/raw",
    "Run": "analysis",
    "Pin": "<web case.json SHA-256>",
    "AnalysisPin": "<web analysis/complete.json SHA-256>"
  },
  {
    "Case": "/cases/db/raw",
    "Run": "analysis",
    "Pin": "<db case.json SHA-256>",
    "AnalysisPin": "<db analysis/complete.json SHA-256>"
  }
]
```

Set `SOURCES` to the JSON file and `OUT` to a new output directory outside both cases. The window is in seconds.

```sh
./piperroot advanced correlate --sources "$SOURCES" --output "$OUT" --window 900
```

Review `links.csv` alongside `timeline.csv`. Keep the resulting `complete.json` digest separately as `REPORT_PIN`.

```sh
./piperroot advanced verify-correlation --output "$OUT" --report-pin "$REPORT_PIN"
```

If there is measured clock skew, add `ClockCorrectionSeconds` and `ClockUncertaintySeconds` to the affected source. The correction is added to observed UTC. Verify ordering independently when uncertainty intervals overlap. Matching request IDs, sessions or SSH key fingerprints are leads, especially when identifiers are reused.
