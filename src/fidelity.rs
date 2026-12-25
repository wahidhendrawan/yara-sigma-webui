//! Conversion fidelity benchmark: a corpus of YARA rules through the
//! YARA -> Sigma -> YARA round trip and the fallback query of every backend,
//! with the constructs that have no exact mapping listed rather than hidden.
//!
//! The built-in corpus (`fidelity/corpus/*.yar`) is representative of public
//! rulesets: Cobalt Strike beacons, encoded PowerShell, webshells, LNK and ELF
//! droppers, macro loaders, agent skills, ransomware notes and browser
//! extensions. The rules are written for this benchmark, not copied from a
//! third-party ruleset; `--corpus DIR` runs the same measurement on a checkout
//! of a public corpus such as YARA-Rules/rules or Elastic protections-artifacts.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::{json, Value};

use crate::backends;
use crate::emitter::{self, PatternFidelity};
use crate::parser::{self, DEFAULT_MAX_PATTERNS, DEFAULT_MAX_PATTERN_LENGTH};
use crate::sig2yar::{self, ReverseOptions};
use crate::Error;

pub const SCHEMA_VERSION: &str = "1.2";

/// The built-in corpus: file name and YARA source, embedded at build time so
/// the benchmark runs from the installed binary.
pub const EMBEDDED_CORPUS: &[(&str, &str)] = &[
    (
        "01-cobalt-strike-beacon.yar",
        include_str!("../fidelity/corpus/01-cobalt-strike-beacon.yar"),
    ),
    (
        "02-powershell-encoded.yar",
        include_str!("../fidelity/corpus/02-powershell-encoded.yar"),
    ),
    (
        "03-emotet-run-key.yar",
        include_str!("../fidelity/corpus/03-emotet-run-key.yar"),
    ),
    (
        "04-webshell-php.yar",
        include_str!("../fidelity/corpus/04-webshell-php.yar"),
    ),
    (
        "05-lnk-dropper.yar",
        include_str!("../fidelity/corpus/05-lnk-dropper.yar"),
    ),
    (
        "06-agent-skill-instruction.yar",
        include_str!("../fidelity/corpus/06-agent-skill-instruction.yar"),
    ),
    (
        "07-macro-loader.yar",
        include_str!("../fidelity/corpus/07-macro-loader.yar"),
    ),
    (
        "08-ransomware-note.yar",
        include_str!("../fidelity/corpus/08-ransomware-note.yar"),
    ),
    (
        "09-ssh-key-planted.yar",
        include_str!("../fidelity/corpus/09-ssh-key-planted.yar"),
    ),
    (
        "10-browser-extension.yar",
        include_str!("../fidelity/corpus/10-browser-extension.yar"),
    ),
    (
        "11-registry-persistence.yar",
        include_str!("../fidelity/corpus/11-registry-persistence.yar"),
    ),
    (
        "12-c2-dns-tunnel.yar",
        include_str!("../fidelity/corpus/12-c2-dns-tunnel.yar"),
    ),
    (
        "13-credential-stealer.yar",
        include_str!("../fidelity/corpus/13-credential-stealer.yar"),
    ),
    (
        "14-linux-miner.yar",
        include_str!("../fidelity/corpus/14-linux-miner.yar"),
    ),
];

/// One YARA rule of the corpus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusRule {
    pub name: String,
    pub source: String,
}

/// The built-in corpus, in file-name order.
pub fn embedded_corpus() -> Vec<CorpusRule> {
    EMBEDDED_CORPUS
        .iter()
        .map(|(name, source)| CorpusRule {
            name: (*name).to_string(),
            source: (*source).to_string(),
        })
        .collect()
}

fn yara_files(root: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    let mut paths: Vec<_> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            yara_files(&path, out);
        } else if path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| matches!(extension, "yar" | "yara"))
        {
            out.push(path);
        }
    }
}

/// Read every `.yar` / `.yara` file under `path`. A file may contain more than
/// one rule (as in public rulesets such as YARA-Rules): each rule is measured
/// separately. A single-rule file keeps its file name; a rule from a
/// multi-rule file is named `<file>#<rule name>`.
pub fn load_corpus(path: &Path) -> Result<Vec<CorpusRule>, Error> {
    if !path.exists() {
        return Err(Error(format!("No YARA files found at {}", path.display())));
    }
    let mut files = Vec::new();
    if path.is_dir() {
        yara_files(path, &mut files);
    } else {
        files.push(path.to_path_buf());
    }
    if files.is_empty() {
        return Err(Error(format!("No YARA files found at {}", path.display())));
    }
    let mut seen = BTreeSet::new();
    let mut corpus = Vec::new();
    for file in &files {
        let source =
            std::fs::read_to_string(file).map_err(|e| Error(format!("{}: {e}", file.display())))?;
        let relative = if path.is_dir() {
            file.strip_prefix(path)
                .map(|p| p.to_string_lossy().into_owned())
                .ok()
        } else {
            None
        };
        let file_name = relative.unwrap_or_else(|| {
            file.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| file.display().to_string())
        });
        let blocks = parser::split_rules(&source);
        let blocks = if blocks.is_empty() {
            vec![source]
        } else {
            blocks
        };
        let multiple = blocks.len() > 1;
        for (index, block) in blocks.into_iter().enumerate() {
            let rule_name =
                parser::rule_name(&block).unwrap_or_else(|| format!("rule{}", index + 1));
            let base = if multiple {
                format!("{file_name}#{rule_name}")
            } else {
                file_name.clone()
            };
            let mut name = base.clone();
            let mut suffix = 2;
            while !seen.insert(name.clone()) {
                name = format!("{base}#{suffix}");
                suffix += 1;
            }
            corpus.push(CorpusRule {
                name,
                source: block,
            });
        }
    }
    if corpus.is_empty() {
        return Err(Error(format!("No YARA files found at {}", path.display())));
    }
    Ok(corpus)
}

/// How often each YARA modifier was mapped, ignored, left unmapped, or only
/// approximated.
#[derive(Debug, Clone, Default)]
pub struct ModifierCoverage {
    pub mapped: BTreeMap<String, usize>,
    pub ignored: BTreeMap<String, usize>,
    pub unmapped: BTreeMap<String, usize>,
    pub approximations: BTreeMap<String, usize>,
}

/// The condition constructs found in the corpus and how many conditions were
/// expressed exactly. A condition that is not exact is listed verbatim.
#[derive(Debug, Clone, Default)]
pub struct ConditionCoverage {
    pub total: usize,
    pub exact: usize,
    pub approximate: usize,
    /// YARA constructs seen in any condition (`filesize`, `at`, `#` count, ...).
    pub constructs: BTreeMap<String, usize>,
    /// Conditions the emitter could not express exactly, verbatim.
    pub approximated: BTreeMap<String, usize>,
}

/// How many YARA patterns are case-sensitive and how many are not.
#[derive(Debug, Clone, Default)]
pub struct CaseCoverage {
    /// Text and regex patterns without `nocase`: case-sensitive in YARA.
    pub sensitive_patterns: usize,
    /// Patterns with `nocase`, plus hex byte patterns (no letter case).
    pub insensitive_patterns: usize,
}

/// One backend's fallback coverage.
#[derive(Debug, Clone)]
pub struct BackendCoverage {
    pub backend: &'static str,
    pub label: &'static str,
    /// The backend has a native `sigma-cli` target.
    pub native_capable: bool,
    /// The target was reported by `sigma list targets` when the benchmark ran.
    pub native_available: bool,
    pub queries: usize,
    pub patterns_covered: usize,
    /// The fallback query has a case-sensitive substring operator.
    pub case_sensitive_fallback: bool,
    /// How many corpus patterns are matched case-sensitively by the fallback
    /// (zero when the backend has no such operator).
    pub case_sensitive_patterns: usize,
    pub failed_rules: Vec<String>,
}

/// One rule's fidelity detail.
#[derive(Debug, Clone)]
pub struct RuleReport {
    pub name: String,
    pub rule: String,
    pub patterns: usize,
    pub exact_patterns: usize,
    pub approximate_patterns: usize,
    pub unmapped_patterns: usize,
    pub text_patterns: usize,
    pub regex_patterns: usize,
    pub hex_patterns: usize,
    pub condition: String,
    pub condition_exact: bool,
    pub round_trip_parseable: bool,
    pub round_trip_values: usize,
    pub round_trip_expected: usize,
    pub round_trip_ok: bool,
    pub warnings: Vec<String>,
}

/// The aggregate fidelity report.
#[derive(Debug, Clone)]
pub struct FidelityReport {
    pub pipeline: String,
    pub corpus: String,
    /// Rules in the corpus, including rules that could not be parsed.
    pub rules: usize,
    /// Rules that parsed and were measured.
    pub measured: usize,
    /// Rules that could not be parsed and were left out of the score.
    pub skipped: Vec<SkippedRule>,
    pub patterns: usize,
    pub exact_patterns: usize,
    pub approximate_patterns: usize,
    pub unmapped_patterns: usize,
    pub text_patterns: usize,
    pub regex_patterns: usize,
    pub hex_patterns: usize,
    pub modifiers: ModifierCoverage,
    pub conditions: ConditionCoverage,
    pub case: CaseCoverage,
    pub round_trip_ok: usize,
    pub round_trip_values: usize,
    pub round_trip_expected: usize,
    pub backends: Vec<BackendCoverage>,
    pub sigma_cli: bool,
    /// Targets reported by the installed sigma-cli (`sigma list targets`).
    pub native_targets: Vec<String>,
    pub score: u8,
    pub pattern_score: u8,
    pub condition_score: u8,
    pub round_trip_score: u8,
    pub backend_score: u8,
    pub rules_detail: Vec<RuleReport>,
}

/// One corpus rule that could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedRule {
    pub name: String,
    pub error: String,
}

fn increment(map: &mut BTreeMap<String, usize>, key: impl Into<String>) {
    *map.entry(key.into()).or_insert(0) += 1;
}

/// YARA condition constructs worth naming in the report when a condition is
/// not exact.
fn condition_constructs(raw: &str) -> Vec<&'static str> {
    let lower = raw.to_ascii_lowercase();
    let mut found = Vec::new();
    if lower.contains("filesize") {
        found.push("filesize");
    }
    if lower.split_whitespace().any(|word| word == "at") {
        found.push("at");
    }
    if lower.split_whitespace().any(|word| word == "in") {
        found.push("in");
    }
    if lower.contains('#') {
        found.push("occurrence count (#)");
    }
    if lower.contains('@') {
        found.push("occurrence offset (@)");
    }
    if lower.contains('!') {
        found.push("occurrence length (!)");
    }
    if lower.contains("of (") {
        found.push("wildcard selector (of (...))");
    } else if lower.contains("of them") {
        let quantifier = lower
            .split_whitespace()
            .find(|word| word.chars().all(|c| c.is_ascii_digit()) && *word != "1");
        if quantifier.is_some() {
            found.push("N of them (N > 1)");
        }
    }
    if lower.contains('(') && !lower.contains("of (") {
        found.push("parentheses");
    }
    if lower.contains("for any") || lower.contains("for all") {
        found.push("for loop");
    }
    if lower.contains("uint")
        || lower.contains("int8")
        || lower.contains("int16")
        || lower.contains("int32")
    {
        found.push("integer read");
    }
    if lower.contains("entrypoint") {
        found.push("entrypoint");
    }
    if lower.contains("matches") {
        found.push("matches operator");
    }
    found
}

fn ratio(part: usize, whole: usize) -> u8 {
    if whole == 0 {
        return 100;
    }
    ((part as f64) * 100.0 / (whole as f64)).round() as u8
}

/// Run the benchmark over `corpus` with `pipeline`; `corpus_label` names where
/// the corpus came from (`embedded`, or the directory given to `--corpus`).
pub fn run(
    corpus: &[CorpusRule],
    pipeline: &str,
    corpus_label: &str,
) -> Result<FidelityReport, Error> {
    // Fail early on an unknown pipeline, as `convert` does.
    let mapping = crate::load_mapping(pipeline)?;
    let sigma = backends::find_sigma();
    let sigma_cli = sigma.is_some();
    let native_targets = sigma
        .as_deref()
        .and_then(backends::installed_targets)
        .unwrap_or_default();
    let mut modifiers = ModifierCoverage::default();
    let mut conditions = ConditionCoverage::default();
    let mut case = CaseCoverage::default();
    let mut rules_detail = Vec::new();
    let mut skipped: Vec<SkippedRule> = Vec::new();
    let mut measured_names: Vec<String> = Vec::new();
    let mut backends_rules: Vec<Vec<Option<usize>>> = vec![Vec::new(); backends::BACKENDS.len()];
    let mut backend_case_sensitive: Vec<usize> = vec![0; backends::BACKENDS.len()];
    let (mut patterns, mut exact_patterns, mut approximate_patterns, mut unmapped_patterns) =
        (0, 0, 0, 0);
    let (mut text_patterns, mut regex_patterns, mut hex_patterns) = (0, 0, 0);
    let (mut round_trip_ok, mut round_trip_values, mut round_trip_expected) = (0, 0, 0);

    for rule in corpus {
        let parsed = match parser::parse_yara_rule(
            &rule.source,
            DEFAULT_MAX_PATTERNS,
            DEFAULT_MAX_PATTERN_LENGTH,
        ) {
            Ok(parsed) => parsed,
            Err(error) => {
                skipped.push(SkippedRule {
                    name: rule.name.clone(),
                    error: error.0,
                });
                continue;
            }
        };
        measured_names.push(rule.name.clone());
        let (sigma, warnings) = emitter::emit_sigma(&parsed, &mapping);

        conditions.total += 1;
        for construct in condition_constructs(&parsed.condition_raw) {
            increment(&mut conditions.constructs, construct);
        }
        let condition_exact = emitter::condition_exact(&parsed);
        if condition_exact {
            conditions.exact += 1;
        } else {
            conditions.approximate += 1;
            increment(&mut conditions.approximated, parsed.condition_raw.clone());
        }

        let mut rule_exact = 0;
        let mut rule_approximate = 0;
        let mut rule_unmapped = 0;
        let (mut rule_text, mut rule_regex, mut rule_hex) = (0, 0, 0);
        for entry in &parsed.strings {
            let mapping = emitter::map_pattern(entry);
            match mapping.fidelity(&entry.kind) {
                PatternFidelity::Exact => rule_exact += 1,
                PatternFidelity::Approximate => rule_approximate += 1,
                PatternFidelity::Unmapped => rule_unmapped += 1,
            }
            match entry.kind.as_str() {
                "text" => {
                    rule_text += 1;
                    let has = |name: &str| entry.modifiers.iter().any(|m| m == name);
                    if has("nocase") {
                        increment(&mut modifiers.mapped, "nocase");
                    }
                    if has("ascii") {
                        increment(&mut modifiers.ignored, "ascii");
                    }
                    if has("private") {
                        increment(&mut modifiers.ignored, "private");
                    }
                    if has("wide") && mapping.sigma_modifiers.contains(&"wide") {
                        increment(&mut modifiers.mapped, "wide");
                    }
                    if has("base64") && mapping.sigma_modifiers.contains(&"base64offset") {
                        increment(&mut modifiers.mapped, "base64");
                    }
                    if has("base64wide") && mapping.sigma_modifiers.contains(&"wide") {
                        increment(&mut modifiers.mapped, "base64wide");
                    }
                    if has("xor") {
                        increment(&mut modifiers.unmapped, "xor");
                    }
                    if has("fullword") {
                        increment(&mut modifiers.unmapped, "fullword");
                    }
                    for modifier in &mapping.unmapped {
                        if modifier == "base64(custom alphabet)" {
                            increment(&mut modifiers.unmapped, modifier.clone());
                        }
                    }
                    for note in &mapping.approximate {
                        increment(&mut modifiers.approximations, note.clone());
                    }
                }
                "regex" => {
                    rule_regex += 1;
                    for (modifier, flag) in [("nocase", "i"), ("multiline", "m"), ("dotall", "s")] {
                        if entry.modifiers.iter().any(|m| m == modifier)
                            && mapping.sigma_modifiers.contains(&flag)
                        {
                            increment(&mut modifiers.mapped, modifier);
                        }
                    }
                    for modifier in &entry.modifiers {
                        if ["ascii", "private"].contains(&modifier.as_str()) {
                            increment(&mut modifiers.ignored, modifier.clone());
                        }
                    }
                    for modifier in &mapping.unmapped {
                        increment(&mut modifiers.unmapped, modifier.clone());
                    }
                }
                _ => {
                    rule_hex += 1;
                    for modifier in &entry.modifiers {
                        if ["ascii", "private"].contains(&modifier.as_str()) {
                            increment(&mut modifiers.ignored, modifier.clone());
                        }
                    }
                }
            }
        }
        patterns += parsed.strings.len();
        exact_patterns += rule_exact;
        approximate_patterns += rule_approximate;
        unmapped_patterns += rule_unmapped;
        text_patterns += rule_text;
        regex_patterns += rule_regex;
        hex_patterns += rule_hex;

        // YARA -> Sigma -> YARA: the reversed rule must parse and keep every
        // text pattern the source declared.
        let expected: Vec<&String> = parsed
            .strings
            .iter()
            .filter(|entry| entry.kind == "text")
            .map(|entry| &entry.value)
            .collect();
        let reversed = serde_yaml_ng::to_value(&sigma).ok().map(|sigma_yaml| {
            sig2yar::convert_sigma_to_yara(&sigma_yaml, &ReverseOptions::default())
        });
        let (parseable, recalled) = match reversed {
            Some(Ok((yara_text, _))) => match parser::parse_yara_rule(
                &yara_text,
                DEFAULT_MAX_PATTERNS,
                DEFAULT_MAX_PATTERN_LENGTH,
            ) {
                Ok(reversed) => {
                    let values = reversed.values();
                    let recalled = expected
                        .iter()
                        .filter(|value| values.contains(value))
                        .count();
                    (true, recalled)
                }
                Err(_) => (false, 0),
            },
            _ => (false, 0),
        };
        let round_trip_ok_rule = parseable && recalled == expected.len();
        if round_trip_ok_rule {
            round_trip_ok += 1;
        }
        round_trip_values += recalled;
        round_trip_expected += expected.len();

        // Every backend's fallback query, without running sigma-cli: the
        // report is offline and deterministic and says whether native
        // conversion is available beside it.
        let query_patterns = backends::patterns_for(&parsed);
        for pattern in &query_patterns {
            if pattern.case_sensitive {
                case.sensitive_patterns += 1;
            } else {
                case.insensitive_patterns += 1;
            }
        }
        for (index, backend) in backends::BACKENDS.iter().enumerate() {
            let covered = match backends::generate_query_with_patterns(
                None,
                backend.id,
                &sigma,
                &query_patterns,
            ) {
                Ok(query) if !query.starts_with("# Unknown backend") => {
                    if backend.fallback_case_sensitive {
                        backend_case_sensitive[index] += query_patterns
                            .iter()
                            .filter(|p| p.case_sensitive && !p.value.trim().is_empty())
                            .count();
                    }
                    Some(
                        query_patterns
                            .iter()
                            .filter(|p| !p.value.trim().is_empty())
                            .count(),
                    )
                }
                _ => None,
            };
            backends_rules[index].push(covered);
        }

        rules_detail.push(RuleReport {
            name: rule.name.clone(),
            rule: parsed.name.clone(),
            patterns: parsed.strings.len(),
            exact_patterns: rule_exact,
            approximate_patterns: rule_approximate,
            unmapped_patterns: rule_unmapped,
            text_patterns: rule_text,
            regex_patterns: rule_regex,
            hex_patterns: rule_hex,
            condition: parsed.condition_raw.clone(),
            condition_exact,
            round_trip_parseable: parseable,
            round_trip_values: recalled,
            round_trip_expected: expected.len(),
            round_trip_ok: round_trip_ok_rule,
            warnings,
        });
    }

    let rules = corpus.len();
    let measured = measured_names.len();
    if measured == 0 {
        return Err(Error(format!(
            "No YARA rules in {} could be parsed",
            corpus_label
        )));
    }
    let backend_coverage: Vec<BackendCoverage> = backends::BACKENDS
        .iter()
        .enumerate()
        .map(|(index, backend)| {
            let covered: Vec<usize> = backends_rules[index]
                .iter()
                .filter_map(|covered| *covered)
                .collect();
            BackendCoverage {
                backend: backend.id,
                label: backend.label,
                native_capable: backend.target.is_some(),
                native_available: backend
                    .target
                    .is_some_and(|target| native_targets.iter().any(|t| t == target)),
                queries: covered.len(),
                patterns_covered: covered.iter().sum(),
                case_sensitive_fallback: backend.fallback_case_sensitive,
                case_sensitive_patterns: backend_case_sensitive[index],
                failed_rules: backends_rules[index]
                    .iter()
                    .enumerate()
                    .filter(|(_, result)| result.is_none())
                    .map(|(rule, _)| {
                        measured_names
                            .get(rule)
                            .cloned()
                            .unwrap_or_else(|| format!("rule {rule}"))
                    })
                    .collect(),
            }
        })
        .collect();

    let pattern_score = ratio(exact_patterns, patterns);
    let condition_score = ratio(conditions.exact, conditions.total);
    let round_trip_score = ratio(round_trip_ok, measured);
    let backend_score = ratio(
        backend_coverage.iter().map(|b| b.queries).sum(),
        measured * backends::BACKENDS.len(),
    );
    let score = ((f64::from(pattern_score) * 0.45)
        + (f64::from(condition_score) * 0.25)
        + (f64::from(round_trip_score) * 0.20)
        + (f64::from(backend_score) * 0.10))
        .round() as u8;

    Ok(FidelityReport {
        pipeline: pipeline.to_string(),
        corpus: corpus_label.to_string(),
        rules,
        measured,
        skipped,
        patterns,
        exact_patterns,
        approximate_patterns,
        unmapped_patterns,
        text_patterns,
        regex_patterns,
        hex_patterns,
        modifiers,
        conditions,
        case,
        round_trip_ok,
        round_trip_values,
        round_trip_expected,
        backends: backend_coverage,
        sigma_cli,
        native_targets,
        score,
        pattern_score,
        condition_score,
        round_trip_score,
        backend_score,
        rules_detail,
    })
}

fn map_json(map: &BTreeMap<String, usize>) -> Value {
    Value::Object(
        map.iter()
            .map(|(key, count)| (key.clone(), json!(count)))
            .collect(),
    )
}

impl FidelityReport {
    /// Stable machine-readable form for CI and for tracking a corpus over time.
    pub fn to_json(&self) -> Value {
        json!({
            "schema_version": SCHEMA_VERSION,
            "pipeline": self.pipeline,
            "corpus": {
                "source": self.corpus,
                "rules": self.rules,
                "measured_rules": self.measured,
                "skipped_rules": self.skipped.len(),
            },
            "skipped": self.skipped.iter().map(|rule| json!({
                "source": rule.name,
                "error": rule.error,
            })).collect::<Vec<_>>(),
            "score": self.score,
            "breakdown": {
                "patterns": self.pattern_score,
                "conditions": self.condition_score,
                "round_trip": self.round_trip_score,
                "backends": self.backend_score,
                "weights": {"patterns": 0.45, "conditions": 0.25, "round_trip": 0.20, "backends": 0.10},
            },
            "patterns": {
                "total": self.patterns,
                "exact": self.exact_patterns,
                "approximate": self.approximate_patterns,
                "unmapped": self.unmapped_patterns,
                "text": self.text_patterns,
                "regex": self.regex_patterns,
                "hex": self.hex_patterns,
            },
            "modifiers": {
                "mapped": map_json(&self.modifiers.mapped),
                "ignored": map_json(&self.modifiers.ignored),
                "unmapped": map_json(&self.modifiers.unmapped),
                "approximations": map_json(&self.modifiers.approximations),
            },
            "conditions": {
                "total": self.conditions.total,
                "exact": self.conditions.exact,
                "approximate": self.conditions.approximate,
                "constructs": map_json(&self.conditions.constructs),
                "approximated": map_json(&self.conditions.approximated),
            },
            "case": {
                "sensitive_patterns": self.case.sensitive_patterns,
                "insensitive_patterns": self.case.insensitive_patterns,
                "fallback_backends": self.backends.iter()
                    .filter(|backend| backend.case_sensitive_fallback)
                    .map(|backend| backend.backend)
                    .collect::<Vec<_>>(),
            },
            "round_trip": {
                "rules": self.rules,
                "ok": self.round_trip_ok,
                "values_expected": self.round_trip_expected,
                "values_recalled": self.round_trip_values,
            },
            "backends": self.backends.iter().map(|backend| json!({
                "backend": backend.backend,
                "label": backend.label,
                "native_capable": backend.native_capable,
                "native_available": backend.native_available,
                "queries": backend.queries,
                "patterns_covered": backend.patterns_covered,
                "case_sensitive_fallback": backend.case_sensitive_fallback,
                "case_sensitive_patterns": backend.case_sensitive_patterns,
                "failed_rules": backend.failed_rules,
            })).collect::<Vec<_>>(),
            "native": {
                "sigma_cli": self.sigma_cli,
                "targets": self.native_targets,
                "note": "fallback queries are measured; sigma-cli conversion is not run (only list targets is probed when sigma is on PATH)",
            },
            "rules": self.rules_detail.iter().map(|rule| json!({
                "source": rule.name,
                "rule": rule.rule,
                "patterns": rule.patterns,
                "exact_patterns": rule.exact_patterns,
                "approximate_patterns": rule.approximate_patterns,
                "unmapped_patterns": rule.unmapped_patterns,
                "condition": rule.condition,
                "condition_exact": rule.condition_exact,
                "round_trip": {
                    "parseable": rule.round_trip_parseable,
                    "values_expected": rule.round_trip_expected,
                    "values_recalled": rule.round_trip_values,
                    "ok": rule.round_trip_ok,
                },
                "warnings": rule.warnings,
            })).collect::<Vec<_>>(),
        })
    }

    /// Human-readable report for the terminal.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        if self.skipped.is_empty() {
            out.push_str(&format!(
                "YARA -> Sigma fidelity: {} rules, {} patterns (pipeline {})\n",
                self.rules, self.patterns, self.pipeline
            ));
        } else {
            out.push_str(&format!(
                "YARA -> Sigma fidelity: {} rules ({} measured, {} skipped), {} patterns (pipeline {})\n",
                self.rules,
                self.measured,
                self.skipped.len(),
                self.patterns,
                self.pipeline
            ));
        }
        out.push_str(&format!(
            "  patterns: {} exact ({}%), {} approximate ({}%), {} unmapped ({}%)\n",
            self.exact_patterns,
            ratio(self.exact_patterns, self.patterns),
            self.approximate_patterns,
            ratio(self.approximate_patterns, self.patterns),
            self.unmapped_patterns,
            ratio(self.unmapped_patterns, self.patterns),
        ));
        out.push_str(&format!(
            "    text {} / regex {} / hex {}\n",
            self.text_patterns, self.regex_patterns, self.hex_patterns
        ));
        out.push_str(&format!(
            "  conditions: {} of {} exact ({}%); {} approximated\n",
            self.conditions.exact,
            self.conditions.total,
            self.condition_score,
            self.conditions.approximate,
        ));
        out.push_str(&format!(
            "  case sensitivity: {} case-sensitive patterns, {} case-insensitive patterns\n",
            self.case.sensitive_patterns, self.case.insensitive_patterns
        ));
        let case_backends: Vec<String> = self
            .backends
            .iter()
            .filter(|backend| backend.case_sensitive_fallback)
            .map(|backend| {
                format!(
                    "{} ({} patterns)",
                    backend.backend, backend.case_sensitive_patterns
                )
            })
            .collect();
        if case_backends.is_empty() {
            out.push_str("  case-sensitive fallback: none (all fallbacks are case-insensitive)\n");
        } else {
            out.push_str(&format!(
                "  case-sensitive fallback: {}; all other fallbacks are case-insensitive\n",
                case_backends.join(", ")
            ));
        }
        out.push_str(&format!(
            "  round trip (Sigma -> YARA): {} of {} rules parse and keep every text pattern ({} of {} values)\n",
            self.round_trip_ok,
            self.measured,
            self.round_trip_values,
            self.round_trip_expected,
        ));
        if self.modifiers.mapped.is_empty() {
            out.push_str("  modifiers mapped: (none)\n");
        } else {
            out.push_str(&format!(
                "  modifiers mapped: {}\n",
                self.modifiers
                    .mapped
                    .iter()
                    .map(|(k, v)| format!("{k} {v}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !self.modifiers.unmapped.is_empty() {
            out.push_str(&format!(
                "  modifiers not mapped: {}\n",
                self.modifiers
                    .unmapped
                    .iter()
                    .map(|(k, v)| format!("{k} {v}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !self.modifiers.approximations.is_empty() {
            out.push_str("  approximations:\n");
            for (note, count) in &self.modifiers.approximations {
                out.push_str(&format!("    {count} x {note}\n"));
            }
        }
        if !self.conditions.approximated.is_empty() {
            out.push_str("  conditions not expressed exactly:\n");
            for (condition, count) in &self.conditions.approximated {
                out.push_str(&format!("    {count} x {condition}\n"));
            }
        }
        if !self.conditions.constructs.is_empty() {
            out.push_str(&format!(
                "  condition constructs seen: {}\n",
                self.conditions
                    .constructs
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !self.skipped.is_empty() {
            out.push_str(&format!("  skipped rules: {}\n", self.skipped.len()));
            for rule in self.skipped.iter().take(10) {
                out.push_str(&format!("    {}: {}\n", rule.name, rule.error));
            }
            if self.skipped.len() > 10 {
                out.push_str(&format!(
                    "    ... and {} more (see --format json)\n",
                    self.skipped.len() - 10
                ));
            }
        }
        out.push_str("  backends (fallback queries; sigma-cli conversion not run):\n");
        for backend in &self.backends {
            out.push_str(&format!(
                "    {:<14} {:<38} {}/{} rules, {}/{} patterns{}\n",
                backend.backend,
                backend.label,
                backend.queries,
                self.measured,
                backend.patterns_covered,
                self.patterns,
                if backend.failed_rules.is_empty() {
                    String::new()
                } else {
                    format!(" (failed: {})", backend.failed_rules.join(", "))
                },
            ));
        }
        out.push_str(&format!(
            "  native conversion available: sigma-cli {}\n",
            if !self.sigma_cli {
                "not on PATH".to_string()
            } else if self.native_targets.is_empty() {
                "on PATH (no targets detected)".to_string()
            } else {
                format!("on PATH (targets: {})", self.native_targets.join(", "))
            }
        ));
        out.push_str(&format!(
            "  components: patterns {}%, conditions {}%, round trip {}%, backends {}%\n",
            self.pattern_score, self.condition_score, self.round_trip_score, self.backend_score
        ));
        out.push_str(&format!("  fidelity score: {}/100\n", self.score));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_corpus_covers_the_reported_constructs() {
        // One rule per file and every source parses.
        let corpus = embedded_corpus();
        assert_eq!(corpus.len(), 14);
        for rule in &corpus {
            let parsed = parser::parse_yara_rule(
                &rule.source,
                DEFAULT_MAX_PATTERNS,
                DEFAULT_MAX_PATTERN_LENGTH,
            )
            .unwrap_or_else(|e| panic!("{}: {}", rule.name, e.0));
            assert!(!parsed.strings.is_empty(), "{}", rule.name);
            assert!(!parsed.condition_raw.is_empty(), "{}", rule.name);
        }
        let report = run(&corpus, "sysmon", "embedded").unwrap();
        // The corpus deliberately contains one rule for each construct below.
        for construct in [
            "filesize",
            "at",
            "occurrence count (#)",
            "wildcard selector (of (...))",
            "N of them (N > 1)",
            "parentheses",
        ] {
            assert!(
                report.conditions.constructs.contains_key(construct),
                "corpus lost construct {construct}: {:?}",
                report.conditions.constructs
            );
        }
        for modifier in ["nocase", "wide", "base64"] {
            assert!(
                report.modifiers.mapped.contains_key(modifier),
                "corpus lost modifier {modifier}: {:?}",
                report.modifiers.mapped
            );
        }
        for modifier in ["fullword", "xor"] {
            assert!(
                report.modifiers.unmapped.contains_key(modifier),
                "corpus lost unmatched modifier {modifier}: {:?}",
                report.modifiers.unmapped
            );
        }
        assert!(report
            .modifiers
            .approximations
            .keys()
            .any(|k| k.contains("ascii and wide")));
        // Flat booleans, parentheses, wildcard selectors and `2 of them` are
        // exact; only `filesize`, `at` and the `#` count remain approximated.
        assert!(report.conditions.exact >= 11, "{}", report.conditions.exact);
        assert_eq!(report.conditions.approximate, 3);
        // Every backend produces a fallback query for every rule, and every
        // extracted pattern is included in it.
        for backend in &report.backends {
            assert_eq!(backend.queries, report.measured, "{}", backend.backend);
            assert!(backend.failed_rules.is_empty(), "{}", backend.backend);
        }
        // Text escapes (`\*`, `\?`, `\\`) keep every text pattern literal, so
        // the reverse converter recalls all of them.
        assert_eq!(report.round_trip_ok, report.rules);
        assert_eq!(report.round_trip_values, report.round_trip_expected);
        assert_eq!(report.unmapped_patterns, 0);
        // YARA text/regex patterns are case-sensitive by default and `nocase`
        // patterns are not; the fallback preserves case only on Kusto and
        // QRadar, never on the other five backends.
        assert!(report.case.sensitive_patterns > 0);
        assert!(report.case.insensitive_patterns > 0);
        assert_eq!(
            report.case.sensitive_patterns + report.case.insensitive_patterns,
            report.patterns
        );
        for backend in &report.backends {
            assert_eq!(
                backend.case_sensitive_patterns,
                if backend.case_sensitive_fallback {
                    report.case.sensitive_patterns
                } else {
                    0
                },
                "{}",
                backend.backend
            );
        }
        assert!(report
            .backends
            .iter()
            .filter(|backend| backend.case_sensitive_fallback)
            .map(|backend| backend.backend)
            .eq(["kusto", "qradar"]));
        // Both constructs with no Sigma equivalent are reported, not hidden.
        assert!(!report.conditions.approximated.is_empty());
        assert!(report.modifiers.unmapped.contains_key("fullword"));
        assert!(report.skipped.is_empty());
        assert!(report.score >= 80, "score {}", report.score);
        // The JSON shape carries the same numbers.
        let json = report.to_json();
        assert_eq!(json["schema_version"], SCHEMA_VERSION);
        assert_eq!(json["score"], json!(report.score));
        assert_eq!(json["rules"].as_array().unwrap().len(), corpus.len());
        assert_eq!(json["corpus"]["measured_rules"], json!(report.measured));
        assert_eq!(json["corpus"]["skipped_rules"], json!(0));
        assert_eq!(json["skipped"], json!([]));
        assert_eq!(
            json["case"]["sensitive_patterns"],
            json!(report.case.sensitive_patterns)
        );
        assert_eq!(
            json["case"]["fallback_backends"],
            json!(["kusto", "qradar"])
        );
        assert_eq!(
            json["backends"][2]["backend"], "kusto",
            "backend order is stable"
        );
        assert_eq!(json["backends"][2]["case_sensitive_fallback"], json!(true));
        assert_eq!(
            json["backends"][2]["case_sensitive_patterns"],
            json!(report.case.sensitive_patterns)
        );
        assert_eq!(json["backends"][0]["case_sensitive_fallback"], json!(false));
        assert_eq!(json["backends"][0]["case_sensitive_patterns"], json!(0));
    }

    #[test]
    fn condition_rewrite_is_exact_only_for_supported_forms() {
        let exact = |condition: &str| {
            emitter::condition_exact(
                &parser::parse_yara_rule(
                    &format!(
                        "rule R {{\n strings:\n  $a = \"a\"\n  $b = \"b\"\n  $c = \"c\"\n  $d = \"d\"\n condition:\n  {condition}\n}}"
                    ),
                    DEFAULT_MAX_PATTERNS,
                    DEFAULT_MAX_PATTERN_LENGTH,
                )
                .unwrap(),
            )
        };
        for condition in [
            "$a and not $b",
            "$a and ($b or $c)",
            "($a or $b) and not ($c and $d)",
            "1 of ($a*)",
            "all of ($a, $b)",
            "2 of them",
            "2 of ($a, $b, $c)",
            "any of them",
            "all of them",
        ] {
            assert!(exact(condition), "expected exact: {condition}");
        }
        for condition in [
            "filesize < 1MB and $a",
            "#a > 1 and $b",
            "$a at 0 or $b",
            "$a in (0..10)",
            "uint16(0) == 0x5a4d and $a",
            "for any of them : ( $a in (0..10) )",
            "$a matches /x/",
            "$missing",
            "2 of ($missing*)",
        ] {
            assert!(!exact(condition), "expected approximate: {condition}");
        }
    }

    #[test]
    fn multi_rule_files_are_split_and_unparseable_rules_are_skipped() {
        let dir = tempfile_dir("fidelity-multi");
        std::fs::write(
            dir.join("pack.yar"),
            "rule One {\n strings:\n  $a = \"alpha\"\n condition:\n  $a\n}\nrule Two {\n strings:\n  $b = \"beta\"\n condition:\n  $b\n}\n",
        )
        .unwrap();
        let loaded = load_corpus(&dir).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].name, "pack.yar#One");
        assert_eq!(loaded[1].name, "pack.yar#Two");
        let report = run(&loaded, "sysmon", dir.to_str().unwrap()).unwrap();
        assert_eq!(report.rules, 2);
        assert_eq!(report.measured, 2);
        assert!(report.skipped.is_empty());
        assert!(report.rules_detail.iter().all(|rule| rule.condition_exact));

        // One over-long pattern makes a rule unparseable: the benchmark keeps
        // measuring the rest and reports the skip instead of aborting.
        let long = "A".repeat(DEFAULT_MAX_PATTERN_LENGTH + 1);
        std::fs::write(
            dir.join("broken.yar"),
            format!(
                "rule Broken {{\n strings:\n  $a = \"{long}\"\n condition:\n  $a\n}}\nrule Fine {{\n strings:\n  $b = \"beta\"\n condition:\n  $b\n}}\n"
            ),
        )
        .unwrap();
        let loaded = load_corpus(&dir).unwrap();
        assert_eq!(loaded.len(), 4);
        let report = run(&loaded, "sysmon", dir.to_str().unwrap()).unwrap();
        assert_eq!(report.rules, 4);
        assert_eq!(report.measured, 3);
        assert_eq!(report.skipped.len(), 1);
        assert_eq!(report.skipped[0].name, "broken.yar#Broken");
        assert!(report.skipped[0].error.contains("maximum length"));
        assert!(report.to_text().contains("3 measured, 1 skipped"));
        let json = report.to_json();
        assert_eq!(json["corpus"]["skipped_rules"], json!(1));
        assert_eq!(json["skipped"][0]["source"], "broken.yar#Broken");
        assert_eq!(json["rules"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn corpus_validation_and_errors() {
        let dir = tempfile_dir("fidelity-corpus");
        let file = dir.join("one.yar");
        std::fs::write(
            &file,
            "rule One { strings: $a = \"a\" condition: any of them }",
        )
        .unwrap();
        let loaded = load_corpus(&file).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].name, "one.yar");
        let loaded = load_corpus(&dir).unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(load_corpus(&dir.join("none"))
            .unwrap_err()
            .0
            .contains("No YARA files"));
        let empty = dir.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        assert!(load_corpus(&empty).unwrap_err().0.contains("No YARA files"));
        let report = run(&loaded, "sysmon", dir.to_str().unwrap()).unwrap();
        assert_eq!(report.rules, 1);
        assert!(run(&loaded, "nope", "x").is_err());
    }

    fn tempfile_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("yar2sig-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
