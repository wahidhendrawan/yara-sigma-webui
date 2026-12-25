# Changelog

All notable changes to this project are documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/),
versioning follows [SemVer](https://semver.org/).

## [3.2.0] - 2026-08-01

### Added
- **Sigma → YARA reverse converter** — `yar2sig reverse <input> [-o <output>]`
  converts Sigma rules back into YARA format. Supports single files,
  multi-document YAML, and batch directory conversion, with `--json` and
  `--verbose` output. Safely extracts patterns, handles boolean conditions,
  sanitizes rule names, and reports warnings for unsupported constructs.
- **Architecture guide** — `docs/architecture.md` documenting components,
  data flow, and extension points.

## [Unreleased]

### Added
- **Case-aware conversion** — YARA text strings are case-sensitive by default, so patterns with
  letters now carry Sigma's `|cased`; `nocase` stays on Sigma's default case-insensitive matching.
  Kusto fallbacks use `contains_cs` and QRadar AQL fallbacks use `LIKE` for case-sensitive
  patterns; the remaining five fallbacks and the pinned native targets are case-insensitive and
  reported as such (`case_sensitive_fallback`, `case_sensitive_patterns`). `|cased` is removed
  before native conversion for the pinned Lucene, Splunk and QRadar AQL backends, which reject
  it; `yar2sig fidelity` now probes `sigma list targets` so a declared target whose plugin is
  missing (Kusto without `pysigma-backend-kusto`) is reported as unavailable.
- **Published benchmark page** — the Pages workflow runs both fidelity gates weekly (and on docs
  changes), uploads `fidelity-published-report`, and publishes summaries and full JSON reports to
  `docs/benchmark.html`; `scripts/benchmark-summary.py` builds the compact summaries. The JSON
  schema is 1.2.
- **Conversion fidelity benchmark** — `yar2sig fidelity [--corpus DIR] [--format text|json] [--min-score N]`
  runs a corpus of YARA rules through YARA → Sigma → YARA and every backend's fallback query, and
  reports exact / approximate / unmapped patterns, mapped and unmapped YARA modifiers, exact and
  approximated condition constructs, round-trip value recall and per-backend coverage. The built-in
  corpus is 14 representative rules under `fidelity/corpus/` (one for each construct, including the
  ones with no equivalent); `--corpus` measures a public corpus instead. CI runs the benchmark with
  `--min-score 75` on every push and pull request. See [`docs/fidelity.md`](docs/fidelity.md).
- **Public corpus benchmark** — `scripts/fetch-public-corpus.sh` downloads YARA-Rules/rules at a
  pinned commit (test time only, not redistributed), and a second CI job measures it with
  `--min-score 40` rule by rule. `--corpus` now splits multi-rule files into one measurement per
  rule and reports rules beyond the parser limits under `skipped` instead of aborting the run.
  Both the embedded and public text/JSON reports are published as workflow artifacts
  (`fidelity-embedded-report`, `fidelity-public-report`).
- **Exact condition rewriting for parentheses, selectors and counts** — `$a and ($b or $c)`,
  `1 of ($a*)`, `all of ($a*)`, selector lists and `N of them` / `N of (...)` (`N > 1`, YARA's
  "at least N") now become exact Sigma conditions. Counts expand into the OR of every
  N-combination when that stays within 64 terms; larger expansions remain approximated with a
  warning. `filesize`, `at`, `in`, occurrence counts, integer reads, loops and `matches` keep the
  previous approximation.
- **Literal Sigma text** — text pattern values escape Sigma's wildcards and escape character
  (`\*`, `\?`, `\\`) so YARA strings containing `*`, `?` or a backslash match literally and
  survive the YARA → Sigma → YARA round trip; the reverse converter decodes the same escapes.
  Regex values (`|re`) are passed through unchanged.

### Changed
- **Safer fallback escaping** — Lucene-style fallbacks now escape whitespace so a multi-word value
  stays one search term; Kusto string literals escape quotes, backslashes, newline, carriage
  return and tab; QRadar keeps escaping `\`, `'`, `%` and `_`. Splunk's inability to escape a
  literal `*`/`?` in a search expression is documented as a fallback limitation.
- **Honest native target reporting** — the README/docs no longer list Kusto as a bundled native
  target; it needs `pysigma-backend-kusto` (not in `requirements.txt`) and otherwise uses the
  fallback. `native_available` in the fidelity report now reflects `sigma list targets`.
- **YARA → Sigma conversion fidelity**
  - String modifiers map to Sigma modifiers where one exists: `wide` → `|wide`, `base64` →
    `|base64offset`, `base64wide` → `|wide|base64offset`, `nocase` → Sigma's default
    case-insensitive matching, and regex flags `i`/`m`/`s` → `|re|i`/`|re|m`/`|re|s`. `ascii` and
    `private` are recognised as no-ops; `xor`, `fullword`, a custom base64 alphabet and `ascii wide`
    together are reported with a warning instead of being silently dropped.
  - Conditions over `$strings` with `and` / `or` / `not`, parentheses, `any of them` /
    `all of them` / `1 of them`, wildcard selectors (`1 of ($a*)`, `all of ($a*)`, selector
    lists) and `N of them` / `N of (...)` are rewritten into the exact Sigma condition instead
    of being joined by the rule's `any` / `all` sense. A condition outside that subset
    (`filesize`, `at`, `in`, occurrence counts, integer reads, loops, `matches`, oversized count
    expansions) keeps the previous approximation and now always carries a warning.
  - Embedded fidelity score is now 86/100 (was 79): conditions 79% (was 57%) and round trip 100%
    (was 93%); patterns 81% and backends 100% are unchanged. The public YARA-Rules/rules score is
    45/100 over 12,920 measured rules (3 skipped). The embedded `--min-score 75` gate is
    unchanged.

## [4.0.0] - 2026-11-08

### Changed
- **Rewritten in Rust (4.0.0, breaking for library users)** — `yar2sig` is now one binary
  built with Cargo (`cargo build --release`). The `convert`, `pipelines`, `query` and
  `reverse` commands and flags, the mapping pipelines (now under `mappings/` and embedded
  at build time), the `POST /api/convert` and `/healthz` contracts, the security headers,
  the size and pattern limits, and the Docker Compose deployment are unchanged. The new
  `yar2sig serve` command (axum) replaces Flask + gunicorn; the Docker image still bundles
  `sigma-cli` for native queries and caps it with `YAR2SIG_SIGMA_CONCURRENCY` (now `2`).
  The Python package and its library API are removed; the crate exposes the same
  functions (`convert`, `convert_all`, `parser::parse_yara_rule`, `emitter::emit_sigma`,
  `emitter::to_detection_rules`, `backends::generate_query`, `sig2yar::*`). CI runs
  `cargo fmt`, `clippy` and `cargo test` instead of pytest and Codecov.
- Multi-field selections are joined as `1 of selN_*` instead of `(selN_1 or selN_2)`, and
  `sigma convert` runs with `--without-pipeline`: native sigma-cli queries now actually work
  (pySigma 0.11 crashed on the parenthesised form and the Splunk backend refused rules without
  a processing pipeline, so the API always fell back to wildcard queries). The QRadar
  target is `q_radar_aql` (the plugin's real name; `qradar` was never accepted).
- The reverse converter now keeps `1 of sel*` / `all of them` terms inside boolean conditions
  (`1 of selection_* and other`) instead of approximating the whole condition.

### Added
- **Detection-Rules layout in the web UI and API** — a checkbox (and `layout` /
  `attack` fields on `POST /api/convert`) returns the rule in the Detection-Rules
  repository layout; the download is named after the rule.
- **Detection-Rules export** — `yar2sig convert --format detection-rules [--attack T1059]`
  writes rules in the layout of the Detection-Rules repository (template key order,
  `modified`, `fields`, no `x_yar2sig` block, ATT&CK technique tag required) so they
  pass its `detection_rules lint`.
- **CLI JSON output** — `yar2sig convert --format json` emits a versioned,
  machine-readable conversion envelope for CI and SIEM pipelines while keeping
  YAML as the backward-compatible default. JSON directory output writes one
  result per file.
- **YARA Sigma Studio refresh** — focused workbench layout with `.yar` import,
  mapping pipeline selector, restored SIEM/EDR query backend selector, and
  dedicated Sigma / Query / Report tabs.
- **Web API query output** — `/api/convert` validates backend names and returns
  the generated native query alongside Sigma YAML and quality metadata.
- **Multi-rule conversion** — `convert_all()` converts every YARA rule in a
  file. CLI writes one `.yml` per rule; the web API returns all rules; the UI
  shows a rule selector when a file contains more than one rule.
- **Conversion confidence score (0–100)** — surfaced in the report, API
  response, and UI (color-coded chip). Caps at 80 when hex/regex patterns are
  present since Sigma cannot match raw bytes.
- **GitHub Actions CI** — pytest matrix (3.9 / 3.12), CLI smoke test, and a
  Docker build + `/healthz` check.
- `CONTRIBUTING.md` and this `CHANGELOG.md`.

### Changed
- Updated web copy and documentation to describe the current Docker Compose
  workflow, file import, backend query generation, and 11-test validation suite.

## [3.0.0] - 2026-06-04

Consolidated release merging v1 and v2 into a single working package.

### Added
- Modular `yar2sig` library: `parser`, `ioc`, `emitter`, `backends`, `cli`.
- IOC classification (9 types) and MITRE ATT&CK tag extraction from `meta`.
- 4 mapping pipelines: `sysmon`, `winsec`, `linux`, `proxy`.
- 7 SIEM/EDR backends with `sigma-cli` native conversion + wildcard fallback.
- Modern web UI with live conversion, tabs, copy/download, samples.
- CLI (`convert` / `pipelines` / `query`) and installable package (`pyproject.toml`).
- Docker-Compose architecture: multi-stage image, gunicorn, bundled `sigma-cli`,
  hardened container (non-root, read-only FS, dropped caps, resource limits),
  `/healthz` endpoint.
- Test suite (pytest), sample rules, unified README.

### Fixed
- Broken relative imports from v2 (`..extractors`, `.parsers`, `.emitters`).
- URL strings being stripped by the `//` comment remover.
- Condition bleeding across rules in multi-rule files.

### Removed
- `version-1` and `version-2` branches (consolidated into `main`).

[Unreleased]: https://github.com/wahidhendrawan/yara-sigma-webui/compare/v3.0.0...HEAD
[3.0.0]: https://github.com/wahidhendrawan/yara-sigma-webui/releases/tag/v3.0.0
