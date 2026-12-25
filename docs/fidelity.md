# Conversion fidelity benchmark

`yar2sig fidelity` measures how much of a YARA rule survives the conversion to
Sigma, the round trip back to YARA, and the fallback query of every SIEM/EDR
backend. It reports what mapped and what did not, instead of leaving the gaps
in the fine print.

```bash
# The built-in corpus (14 rules, 42 patterns), human-readable
yar2sig fidelity

# Machine-readable report (schema 1.2)
yar2sig fidelity --format json

# Gate a pull request: exit 1 when the score drops below 75
yar2sig fidelity --min-score 75

# Fetch a pinned public corpus, then measure it (YARA-Rules/rules by default)
scripts/fetch-public-corpus.sh --dest .corpus/yara-rules
yar2sig fidelity --corpus .corpus/yara-rules --pipeline sysmon --min-score 40
```

`--corpus` accepts a file or a directory; `.yar` and `.yara` files are read in
path order, and a file with several rules is split into one measurement per
rule. A rule that cannot be parsed under the safety limits (for example more
than 500 patterns or a pattern over 10,000 characters) is listed under
`skipped` and left out of the score instead of aborting the whole corpus.

CI runs the embedded benchmark with `--min-score 75` on every push and pull
request, and a second job downloads the pinned public corpus and runs it with
`--min-score 40`. Both jobs publish text and JSON reports as workflow artifacts
(`fidelity-embedded-report` and `fidelity-public-report`); the CLI smoke test
runs the embedded benchmark against the release binary.

The [Pages workflow](../.github/workflows/pages.yml) also runs both gates on a
weekly schedule (and on every docs change), publishes the results to the
[live benchmark page](https://wahidhendrawan.github.io/yara-sigma-webui/benchmark.html),
and uploads the full and compact JSON reports as the
`fidelity-published-report` artifact. The page is public and always shows the
last successful run; a failing gate blocks the deployment instead of
publishing a lower score.

## What it measures

| Component | Weight | What it answers |
|---|---|---|
| Patterns | 45% | How many YARA strings have an exact equivalent in Sigma (a text pattern whose modifiers all map); regex, hex and approximated modifiers count as approximate |
| Conditions | 25% | How many `condition:` expressions the emitter expresses exactly |
| Round trip | 20% | How many rules survive YARA -> Sigma -> YARA: the reversed rule parses and keeps every text pattern |
| Backends | 10% | How many rule x backend fallback queries are produced |

The score is the weighted sum, rounded to 0-100. It is a measure of
**structural coverage**, not of detection quality: a high score does not mean
the generated Sigma rule detects the same events as the YARA rule, only that
fewer constructs were silently lost. The known semantic gaps are below.

Case sensitivity is reported alongside the score (how many patterns are
case-sensitive and which fallbacks preserve case) but is not a separate weight:
`|cased` is already part of pattern mapping, so the weights and the 86/45
baseline stay comparable with earlier reports.

## The built-in corpus

The 14 rules in [`fidelity/corpus`](../fidelity/corpus) are representative of
public rulesets: Cobalt Strike beacon indicators, encoded PowerShell, run-key
persistence, a PHP webshell, an LNK dropper, prompt injection in an agent
skill, an Office macro loader, a ransomware note, an SSH key planted through
`authorized_keys`, browser-extension token theft, registry persistence, DNS
tunnel tooling, a credential stealer and a Linux miner. They are written for
this benchmark, not copied from a third-party ruleset, so the corpus carries no
third-party licence. `--corpus DIR` runs the same measurement over a checkout
of a public corpus such as [YARA-Rules/rules](https://github.com/Yara-Rules/rules),
[Elastic protections-artifacts](https://github.com/elastic/protections-artifacts)
or [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base).

The corpus deliberately contains one rule for each construct below, so the
report cannot read as a perfect score and every known gap has a witness.

### Public corpus

[`scripts/fetch-public-corpus.sh`](../scripts/fetch-public-corpus.sh) downloads
[YARA-Rules/rules](https://github.com/Yara-Rules/rules) at the pinned commit
`0f93570194a80d2f2032869055808b0ddcdfb360` (2026-12-24) into
`.corpus/yara-rules`. YARA-Rules/rules is licensed under GPL-2.0; the rules are
downloaded at test time and are not part of this repository. The script accepts
`--dest`, `--pin` and `--repo` so another corpus can be pinned the same way,
and the same `--corpus` flag reads a local checkout of any corpus. Check the
licence of a corpus before redistributing it or its rules.

### YARA string modifiers

| YARA modifier | Mapped to | Class |
|---|---|---|
| `ascii` | (default; no modifier needed) | ignored |
| `private` | (declaration visibility; does not change matching) | ignored |
| `nocase` | Sigma's default case-insensitive string matching | mapped |
| `wide` | `\|wide` (UTF-16LE), placed before `contains` | mapped |
| `base64` | `\|base64offset` (all three alignments) | mapped |
| `base64wide` | `\|wide\|base64offset` | mapped |
| `fullword` | — | **not mapped** |
| `xor` | — | **not mapped** |
| `base64("custom")` | — (Sigma encodes the standard alphabet) | **not mapped** |
| regex flags `i`, `m`, `s` | `\|re\|i`, `\|re\|m`, `\|re\|s` | mapped |
| text case sensitivity (YARA default) | `\|cased` in Sigma; Kusto `contains_cs`, QRadar AQL `LIKE` in fallbacks | mapped with backend limits (see known limits) |
| `ascii wide` together | only the ASCII form is emitted | approximated |
| `wide` on non-ASCII text | — | approximated |
| `base64` + `base64wide` together | only the standard base64 form | approximated |
| hex strings | emitted as a hash/byte pattern warning; Sigma cannot match raw bytes | approximate |

Text patterns are also escaped for Sigma: `\`, `*` and `?` are written with a
leading backslash so they match literally instead of acting as Sigma wildcards
or escapes. The reverse converter decodes the same escapes, so a text pattern
containing `*`, `?` or a backslash survives the round trip unchanged. Regex
values (`|re`) are passed through untouched.

A text pattern with at least one cased letter gets `|cased` when it has no
`nocase`; `nocase` stays on Sigma's default case-insensitive matching. Patterns
made only of digits or punctuation carry no letter case and need no modifier.
`|cased` comes after transformations such as `wide`/`base64offset` and before
`contains` (`CommandLine|wide|cased|contains`), which pySigma parses as a
case-sensitive transformed string.

Fallback queries receive the raw pattern plus its YARA case sensitivity and
escape each backend's query language:

- **Lucene-style fallbacks** escape Lucene special characters and whitespace,
  so `powershell -enc` stays one term instead of splitting into two.
- **Kusto** escapes quotes, backslashes, newline, carriage return and tab in
  its string literals.
- **QRadar AQL** escapes `\`, `'`, `%` and `_` for `LIKE ... ESCAPE '\\'`.
- **Splunk** escapes quotes and backslashes. SPL search strings cannot escape
  a literal `*` or `?` (`\*` is not an escape in a search expression), so a
  pattern containing them is matched as a wildcard in the fallback; that
  limitation is not hidden.

### Condition constructs

Expressed exactly:

- `any of them`, `1 of them` -> `or` over every selection
- `all of them` -> `and` over every selection (a multi-field selection stays
  its own `1 of selN_*` group)
- a boolean over declared `$strings` with `and`, `or`, `not`, parentheses and
  nesting, for example `$a and not $b`, `$a or $b or $c`, or
  `$a and ($b or $c)`
- wildcard selectors and selector lists: `1 of ($a*)`, `all of ($a*)`,
  `1 of ($a, $b)`
- `N of them` / `N of (...)` with `N > 1`: YARA means "at least N", so the
  emitter expands the condition into the OR of every N-combination. `2 of them`
  over four strings becomes the six pairs; `all of`-style expansion still
  applies when `N` equals the set size.

Approximated (the emitter falls back to `any`/`all` and adds a warning):

- count expansions that would need more than 64 terms (`6 of them` over 12
  strings, for example); Sigma's own condition language only has `1`/`any`/`all`
  quantifiers, so `N of` has to be expanded
- `filesize`, `at`, `in`, integer reads (`uint16(0)`, ...), `entrypoint`
- occurrence counts and offsets: `#a > 2`, `@a`, `!a`
- `for any` / `for all` loops and `matches`
- rules with an empty or otherwise unparseable condition (some public rule
  files contain these)

### Round trip and backends

The round trip converts the emitted Sigma rule back with the best-effort
Sigma -> YARA converter (`yar2sig reverse`) and checks the reversed rule parses
and keeps every text pattern. Because the emitter escapes Sigma's wildcards and
backslash, and the reverse converter decodes the same escapes, text values come
back as literal YARA text. A text value that still contains an unescaped Sigma
wildcard (for example from a hand-written Sigma rule) is read as a wildcard and
comes back as a YARA regex, so it is not counted as preserved; the report shows
the values recalled against expected.

On the embedded corpus every text value survives (37 of 37). On the public
corpus the small gap (14,359 of 14,644 values; 12,911 of 12,920 measured rules)
comes from non-ASCII strings emitted as `\xHH` byte escapes, which the parser
maps byte-wise, and from rules whose reverse conversion hits the 500-pattern
limit.

The per-backend section generates the fallback query for all seven backends:
Elastic, Splunk, Kusto, QRadar, Carbon Black, SentinelOne and CrowdStrike. It
does **not** run `sigma-cli` conversion, so the benchmark is deterministic and
offline; it only probes `sigma list targets` when `sigma` is on PATH;
the report records whether `sigma` is on PATH, which native targets the
installed CLI reports (`sigma list targets`), and `yar2sig query` covers native
conversion. An installed `sigma-cli` with the pinned `requirements.txt` reports
the `lucene`, `splunk` and `q_radar_aql` targets; the `kusto` target additionally
needs `pysigma-backend-kusto`, which is not pinned, so Kusto is reported as
unavailable (`native_available: false`, shown as `plugin missing` on the
benchmark page) and uses its fallback unless that plugin is installed. Carbon
Black, SentinelOne and CrowdStrike always use the fallback.

The fallback for Kusto uses `contains_cs` for case-sensitive patterns and
`contains` for `nocase`; QRadar AQL uses `LIKE` and `ILIKE` the same way. The
remaining five fallbacks have only case-insensitive search operators and are
reported as such (`case_sensitive_fallback: false`,
`case_sensitive_patterns: 0`). The report also counts case-sensitive and
case-insensitive patterns across the corpus.

## Current result

Measured on the built-in corpus with the `sysmon` pipeline (the score is the
same on the other pipelines except for the mapped fields):

```
YARA -> Sigma fidelity: 14 rules, 42 patterns (pipeline sysmon)
  patterns: 34 exact (81%), 8 approximate (19%), 0 unmapped (0%)
    text 37 / regex 3 / hex 2
  conditions: 11 of 14 exact (79%); 3 approximated
  case sensitivity: 33 case-sensitive patterns, 9 case-insensitive patterns
  case-sensitive fallback: kusto (33 patterns), qradar (33 patterns); all other fallbacks are case-insensitive
  round trip (Sigma -> YARA): 14 of 14 rules parse and keep every text pattern (37 of 37 values)
  modifiers mapped: base64 1, dotall 1, nocase 7, wide 3
  modifiers not mapped: fullword 1, xor 1
  approximations:
    1 x ascii and wide together: only the ASCII form is emitted
  conditions not expressed exactly:
    1 x #note > 1 and all of them
    1 x $pool at 0 or $wallet
    1 x filesize < 2MB and all of them
  condition constructs seen: N of them (N > 1), at, filesize, occurrence count (#), parentheses, wildcard selector (of (...))
  backends (fallback queries; sigma-cli conversion not run):
    elasticsearch  Elastic (Lucene/KQL)                   14/14 rules, 42/42 patterns
    splunk         Splunk SPL                             14/14 rules, 42/42 patterns
    kusto          Microsoft Sentinel / Defender (KQL)    14/14 rules, 42/42 patterns
    qradar         IBM QRadar AQL                         14/14 rules, 42/42 patterns
    carbonblack    VMware Carbon Black                    14/14 rules, 42/42 patterns
    sentinelone    SentinelOne Deep Visibility            14/14 rules, 42/42 patterns
    crowdstrike    CrowdStrike Falcon                     14/14 rules, 42/42 patterns
  native conversion available: sigma-cli not on PATH
  components: patterns 81%, conditions 79%, round trip 100%, backends 100%
  fidelity score: 86/100
```

`native conversion available` depends on the machine: CI has no `sigma-cli`, so
the published artifact shows `not on PATH`. On a machine with a working
`sigma-cli` the line lists the targets it reports from `sigma list targets`;
`sigma-cli` conversion is not run by the benchmark either way; only
`sigma list targets` is probed when a working `sigma-cli` is on PATH.

## Public corpus result

Measured on YARA-Rules/rules at commit
`0f93570194a80d2f2032869055808b0ddcdfb360` with the `sysmon` pipeline. This is
the report CI publishes as the `fidelity-public-report` artifact:

```
YARA -> Sigma fidelity: 12923 rules (12920 measured, 3 skipped), 26886 patterns (pipeline sysmon)
  patterns: 6523 exact (24%), 20363 approximate (76%), 0 unmapped (0%)
    text 14644 / regex 326 / hex 11916
  conditions: 1958 of 12920 exact (15%); 10962 approximated
  case sensitivity: 13051 case-sensitive patterns, 13835 case-insensitive patterns
  case-sensitive fallback: kusto (13051 patterns), qradar (13051 patterns); all other fallbacks are case-insensitive
  round trip (Sigma -> YARA): 12911 of 12920 rules parse and keep every text pattern (14359 of 14644 values)
  modifiers mapped: nocase 1919, wide 1552
  modifiers not mapped: fullword 5747, wide 140
  approximations:
    2505 x ascii and wide together: only the ASCII form is emitted
  condition constructs seen: N of them (N > 1), at, filesize, for loop, in, integer read, occurrence count (#), occurrence length (!), occurrence offset (@), parentheses, wildcard selector (of (...))
  skipped rules: 3
    malware/MALW_Furtim.yar#_84b76d..._0: Rule exceeds maximum pattern count (500)
    malware/MALW_Furtim.yar#_370c43..._1: Rule exceeds maximum pattern count (500)
    utils/suspicious_strings.yar#Obfuscated_Strings: Rule exceeds maximum pattern count (500)
  backends (fallback queries; sigma-cli conversion not run):
    elasticsearch  Elastic (Lucene/KQL)                   12920/12920 rules, 26886/26886 patterns
    splunk         Splunk SPL                             12920/12920 rules, 26886/26886 patterns
    kusto          Microsoft Sentinel / Defender (KQL)    12920/12920 rules, 26886/26886 patterns
    qradar         IBM QRadar AQL                         12920/12920 rules, 26886/26886 patterns
    carbonblack    VMware Carbon Black                    12920/12920 rules, 26886/26886 patterns
    sentinelone    SentinelOne Deep Visibility            12920/12920 rules, 26886/26886 patterns
    crowdstrike    CrowdStrike Falcon                     12920/12920 rules, 26886/26886 patterns
  native conversion available: sigma-cli not on PATH
  components: patterns 24%, conditions 15%, round trip 100%, backends 100%
  fidelity score: 45/100
```

The public report above is abridged: the long `conditions not expressed
exactly` list (every approximated condition, with counts) and the full skipped
rule names are in the JSON artifact linked from the benchmark page.

The public score is much lower than the embedded score because YARA-Rules/rules
is a file and memory scanning corpus, not a log-event corpus: 11,916 of its
26,886 patterns are hex, 9,159 conditions use `at`, 5,747 patterns carry
`fullword` and 2,505 combine `ascii wide`. Sigma has no equivalent for those
constructs, so the score measures structural loss, not detection quality. The
`--min-score 40` gate on the public job only catches regressions on the pinned
commit; the embedded `--min-score 75` gate is the stricter one.

## Known semantic limits

- **Case sensitivity.** YARA text strings are case-sensitive by default, so a
  pattern with letters carries Sigma's `|cased`; `nocase` stays on Sigma's
  default case-insensitive matching, and digit/punctuation-only patterns need
  no modifier. In fallbacks, only Kusto (`contains_cs` vs `contains`) and
  QRadar AQL (`LIKE` vs `ILIKE`) can express case sensitivity; the other five
  fallbacks have no case-sensitive substring operator and remain
  case-insensitive. The native targets pinned in `requirements.txt` (Lucene,
  Splunk, QRadar AQL) also reject `|cased`; `yar2sig query` removes the
  modifier before native conversion so the native query still runs, but it is
  case-insensitive. `yar2sig convert` keeps `|cased` in the Sigma rule, so a
  manual `sigma convert` with those pinned plugins needs a newer backend that
  implements `|cased`, or the modifier removed. This is the main remaining
  case gap; use the QRadar/Kusto fallback (no `sigma-cli`) for a case-sensitive
  fallback query.
- **Fallback value escaping.** Lucene-style fallbacks escape query special
  characters and whitespace; Kusto escapes quotes, backslashes and control
  characters; QRadar escapes `\`, `'`, `%` and `_`. Splunk search strings
  cannot escape a literal `*` or `?`, so those characters act as wildcards in
  the Splunk fallback. Fallbacks also do not interpret YARA regex syntax; a
  regex pattern is matched as its literal source text, which is why regex
  patterns count as approximate.
- **Native target availability.** A backend can declare a `sigma-cli` target
  while its plugin is not installed. `kusto` is declared but
  `pysigma-backend-kusto` is not in `requirements.txt`; the report runs
  `sigma list targets` and marks targets it does not see as `plugin missing`
  (the JSON field is `native_available: false`) instead of counting them as
  available.
- **Byte semantics.** YARA matches bytes in files; Sigma matches fields in log
  events. Hex patterns, `filesize`, `at`, `in` and integer reads have no
  direct equivalent; they are emitted with a warning or approximated.
- **Sigma escape semantics.** Text values are escaped (`\*`, `\?`, `\\`) so
  Sigma matches the YARA bytes literally; the reverse converter decodes the
  same escapes. Round trip is complete for the embedded corpus. Non-ASCII text
  is emitted as `\xHH` byte escapes and currently does not survive the parser
  byte-wise, and the reverse converter's 500-pattern limit truncates the
  largest rules; both account for the public-corpus round-trip gap.
- **Conditions.** The exact subset is listed above. A condition outside it is
  joined as `any`/`all` of the declared patterns and flagged with a warning;
  the round trip does not prove the boolean expression is preserved. Count
  expansions are capped at 64 terms so a large `N of ...` stays approximate
  rather than generating a huge condition.
- **Backends.** The benchmark covers fallback query generation, not native
  `sigma-cli` output or per-backend field mapping. Each backend's fallback
  field and case-sensitivity capability are fixed by `src/backends.rs`.
- **Corpus.** Fourteen rules are a coverage check, not a statistical sample of
  real rulesets; use `--corpus` with a public corpus for a larger measurement,
  and read the report as a list of mapped and unmapped constructs rather than
  as a recall estimate. A public corpus is measured rule by rule, rules beyond
  the parser limits are listed under `skipped`, and third-party rules are not
  redistributed with this repository.

## Library API

```rust
use yar2sig::fidelity::{embedded_corpus, run};

let report = run(&embedded_corpus(), "sysmon", "embedded")?;
println!("{}", report.to_text());
let json = report.to_json(); // schema_version 1.2: case coverage, backend case fields, skipped[]
```

`load_corpus(path)` reads a file or directory of `.yar` / `.yara` files and
splits multi-rule files into one entry per rule; `FidelityReport` exposes
`measured`, `skipped`, `case` and per-backend `case_sensitive_fallback` /
`case_sensitive_patterns`. `condition_exact` and `map_pattern` in
`yar2sig::emitter` expose the per-rule classification the report is built
from. `backends::patterns_for(&parsed)` builds the `QueryPattern` list with
YARA case sensitivity for `generate_query_patterns`.
