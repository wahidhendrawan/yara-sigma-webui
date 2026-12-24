# Conversion fidelity benchmark

`yar2sig fidelity` measures how much of a YARA rule survives the conversion to
Sigma, the round trip back to YARA, and the fallback query of every SIEM/EDR
backend. It reports what mapped and what did not, instead of leaving the gaps
in the fine print.

```bash
# The built-in corpus (14 rules, 42 patterns), human-readable
yar2sig fidelity

# Machine-readable report
yar2sig fidelity --format json

# Gate a pull request: exit 1 when the score drops below 75
yar2sig fidelity --min-score 75

# Measure a public corpus you already have checked out
yar2sig fidelity --corpus ../YARA-Rules/rules --pipeline sysmon --min-score 60
```

CI runs `yar2sig fidelity --min-score 75` on every push and pull request, and
the CLI smoke test runs it against the release binary.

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
| `ascii wide` together | only the ASCII form is emitted | approximated |
| `wide` on non-ASCII text | — | approximated |
| `base64` + `base64wide` together | only the standard base64 form | approximated |
| hex strings | emitted as a hash/byte pattern warning; Sigma cannot match raw bytes | approximate |

### Condition constructs

Expressed exactly:

- `any of them`, `1 of them` -> `or` over every selection
- `all of them` -> `and` over every selection (a multi-field selection stays
  its own `1 of selN_*` group)
- a flat boolean over declared `$strings` with `and`, `or` and `not`, for
  example `$a and not $b` or `$a or $b or $c`

Approximated (the emitter falls back to `any`/`all` and adds a warning):

- parenthesised expressions: `$a and ($b or $c)`
- wildcard selectors: `1 of ($a*)`, `all of ($a*)`
- `N of them` with `N > 1` (Sigma has no such quantifier)
- `filesize`, `at`, `in`, integer reads (`uint16(0)`, ...), `entrypoint`
- occurrence counts and offsets: `#a > 2`, `@a`, `!a`
- `for any` / `for all` loops and `matches`

### Round trip and backends

The round trip converts the emitted Sigma rule back with the best-effort
Sigma -> YARA converter (`yar2sig reverse`) and checks the reversed rule parses
and keeps every text pattern. A text pattern containing `*` or `?` is read as a
Sigma wildcard and comes back as a YARA regex, so it is not counted as
preserved; the report shows the values recalled against expected.

The per-backend section generates the fallback query for all seven backends:
Elastic, Splunk, Kusto, QRadar, Carbon Black, SentinelOne and CrowdStrike. It
does **not** run `sigma-cli`, so the benchmark is deterministic and offline;
the report records whether `sigma` is on PATH and which backends have a native
target, and `yar2sig query` covers native conversion. With `sigma` available,
four backends (Elastic, Splunk, Kusto, QRadar) can convert natively; Carbon
Black, SentinelOne and CrowdStrike always use the fallback.

## Current result

Measured on the built-in corpus with the `sysmon` pipeline (the score is the
same on the other pipelines except for the mapped fields):

```
YARA -> Sigma fidelity: 14 rules, 42 patterns (pipeline sysmon)
  patterns: 34 exact (81%), 8 approximate (19%), 0 unmapped (0%)
    text 37 / regex 3 / hex 2
  conditions: 8 of 14 exact (57%); 6 approximated
  round trip (Sigma -> YARA): 13 of 14 rules parse and keep every text pattern (36 of 37 values)
  modifiers mapped: base64 1, dotall 1, nocase 7, wide 3
  modifiers not mapped: fullword 1, xor 1
  approximations:
    1 x ascii and wide together: only the ASCII form is emitted
  conditions not expressed exactly:
    1 x #note > 1 and all of them
    1 x $key and ($reg or $sch)
    1 x $pool at 0 or $wallet
    1 x 1 of ($a*)
    1 x 2 of them
    1 x filesize < 2MB and all of them
  condition constructs seen: N of them (N > 1), at, filesize, occurrence count (#), parentheses, wildcard selector (of (...))
  backends (fallback queries; sigma-cli not run):
    elasticsearch  Elastic (Lucene/KQL)                   14/14 rules, 42/42 patterns
    splunk         Splunk SPL                             14/14 rules, 42/42 patterns
    kusto          Microsoft Sentinel / Defender (KQL)    14/14 rules, 42/42 patterns
    qradar         IBM QRadar AQL                         14/14 rules, 42/42 patterns
    carbonblack    VMware Carbon Black                    14/14 rules, 42/42 patterns
    sentinelone    SentinelOne Deep Visibility            14/14 rules, 42/42 patterns
    crowdstrike    CrowdStrike Falcon                     14/14 rules, 42/42 patterns
  native conversion available: sigma-cli on PATH
  components: patterns 81%, conditions 57%, round trip 93%, backends 100%
  fidelity score: 79/100
```

`native conversion available` depends on the machine; `sigma-cli` is not run
by the benchmark either way.

## Known semantic limits

- **Case sensitivity.** YARA text strings are case-sensitive by default; Sigma
  string matching is case-insensitive by default. Adding `|cased` to every text
  selection would be closer to YARA, but three of the four native backends
  (Elasticsearch Lucene, Kusto, QRadar) do not implement case-sensitive
  matching, so their native conversion would fail and fall back. `nocase`
  strings, and regexes without `i`, are therefore the only case-exact ones.
- **Byte semantics.** YARA matches bytes in files; Sigma matches fields in log
  events. Hex patterns, `filesize`, `at`, `in` and integer reads have no
  direct equivalent; they are emitted with a warning or approximated.
- **Wildcards in text values.** Sigma reads `*` and `?` inside values as
  wildcards; a YARA text string containing them is not escaped, so its Sigma
  selection matches more broadly and the round trip sees it as a wildcard.
- **Conditions.** The exact subset is listed above. A condition outside it is
  joined as `any`/`all` of the declared patterns and flagged with a warning;
  the round trip does not prove the boolean expression is preserved.
- **Backends.** The benchmark covers fallback query generation, not native
  `sigma-cli` output or per-backend field mapping. Each backend's fallback
  field is fixed by `src/backends.rs`.
- **Corpus.** Fourteen rules are a coverage check, not a statistical sample of
  real rulesets; use `--corpus` with a public corpus for a larger measurement,
  and read the report as a list of mapped and unmapped constructs rather than
  as a recall estimate.

## Library API

```rust
use yar2sig::fidelity::{embedded_corpus, run};

let report = run(&embedded_corpus(), "sysmon", "embedded")?;
println!("{}", report.to_text());
let json = report.to_json();
```

`load_corpus(path)` reads a file or directory of `.yar` / `.yara` files,
`condition_exact` and `map_pattern` in `yar2sig::emitter` expose the per-rule
classification the report is built from.
