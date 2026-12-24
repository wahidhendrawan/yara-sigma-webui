//! Sigma rule emitter: a parsed YARA rule plus a mapping pipeline -> a Sigma rule
//! (`serde_json::Value` with keys in emission order, ready for YAML) and a conversion report.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::ioc::classify_pattern;
use crate::parser::ParsedRule;
use crate::{py_str, truthy, Error};

static MITRE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bT\d{4}(?:\.\d{3})?\b").unwrap());
static ATTACK_TECHNIQUE_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^attack\.t\d{4}(?:\.\d{3})?$").unwrap());
static COMPLEX_CONDITION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b\d+\s+of\b|\$[A-Za-z0-9_]*\*|for\s+any|for\s+all").unwrap()
});
/// Key order of templates/sigma.yml in github.com/wahidhendrawan/Detection-Rules.
pub const DETECTION_RULES_ORDER: &[&str] = &[
    "title",
    "id",
    "status",
    "description",
    "author",
    "date",
    "modified",
    "references",
    "logsource",
    "detection",
    "fields",
    "falsepositives",
    "level",
    "tags",
];

/// Faithfulness of one YARA string declaration's mapping to a Sigma selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatternFidelity {
    /// A text pattern whose modifiers all have a Sigma equivalent.
    Exact,
    /// A regex, a hex pattern, or a text pattern with a modifier or
    /// combination that is only approximated.
    Approximate,
    /// Not emitted at all (no pattern currently; kept for the report shape).
    Unmapped,
}

/// How one YARA string declaration maps into a Sigma selection.
#[derive(Debug, Clone, Default)]
pub struct PatternMapping {
    /// Modifiers for the Sigma field key: `wide` and `base64offset` before
    /// `contains`; regex flags (`i`, `m`, `s`) after `re`.
    pub sigma_modifiers: Vec<&'static str>,
    /// Modifiers with no Sigma equivalent.
    pub unmapped: Vec<String>,
    /// Notes on a combination that is emitted only approximately.
    pub approximate: Vec<String>,
}

impl PatternMapping {
    /// How much of this pattern's matching behaviour survives the mapping.
    pub fn fidelity(&self, kind: &str) -> PatternFidelity {
        if kind != "text" || !self.approximate.is_empty() || !self.unmapped.is_empty() {
            PatternFidelity::Approximate
        } else {
            PatternFidelity::Exact
        }
    }
}

/// Map a YARA string declaration's modifiers to Sigma modifiers.
///
/// `ascii` and `private` do not change what a pattern matches. `nocase`
/// matches Sigma's default case-insensitive string matching, so it adds no
/// modifier; the case-sensitivity gap of a plain YARA string (case-sensitive
/// by default) is a property of the target backend, not a modifier. `wide`,
/// `base64` and `base64wide` map to `wide` / `base64offset`; `xor`, `fullword`
/// and a custom base64 alphabet have no Sigma equivalent. A regex carries
/// `i`, `m` and `s` flags. A hex pattern has no byte-level equivalent.
pub fn map_pattern(entry: &crate::parser::StringEntry) -> PatternMapping {
    let has = |name: &str| entry.modifiers.iter().any(|m| m == name);
    let mut mapping = PatternMapping::default();
    match entry.kind.as_str() {
        "regex" => {
            for (modifier, flag) in [("nocase", "i"), ("multiline", "m"), ("dotall", "s")] {
                if has(modifier) {
                    mapping.sigma_modifiers.push(flag);
                }
            }
            for modifier in &entry.modifiers {
                if !["nocase", "multiline", "dotall", "ascii", "private"]
                    .contains(&modifier.as_str())
                {
                    mapping.unmapped.push(modifier.clone());
                }
            }
            return mapping;
        }
        "hex" => return mapping,
        _ => {}
    }
    let mut unknown: Vec<String> = entry
        .modifiers
        .iter()
        .filter(|m| {
            ![
                "ascii",
                "private",
                "nocase",
                "wide",
                "base64",
                "base64wide",
                "xor",
                "fullword",
                "base64-custom",
            ]
            .contains(&m.as_str())
        })
        .cloned()
        .collect();
    unknown.sort();
    unknown.dedup();
    mapping.unmapped.extend(unknown);
    if has("xor") {
        mapping.unmapped.push("xor".to_string());
    }
    if has("fullword") {
        mapping.unmapped.push("fullword".to_string());
    }
    if has("base64-custom") {
        mapping.unmapped.push("base64(custom alphabet)".to_string());
    } else {
        let base64 = has("base64");
        let base64wide = has("base64wide");
        match (base64, base64wide) {
            (true, true) => {
                mapping.sigma_modifiers.push("base64offset");
                mapping.approximate.push(
                    "base64 and base64wide together: only the standard base64 form is emitted"
                        .to_string(),
                );
            }
            (true, false) => {
                if has("wide") {
                    mapping.sigma_modifiers.push("wide");
                }
                mapping.sigma_modifiers.push("base64offset");
            }
            (false, true) => {
                mapping.sigma_modifiers.push("wide");
                mapping.sigma_modifiers.push("base64offset");
            }
            (false, false) if has("wide") => {
                if has("ascii") {
                    mapping.approximate.push(
                        "ascii and wide together: only the ASCII form is emitted".to_string(),
                    );
                } else if !entry.value.is_ascii() {
                    mapping.approximate.push(
                        "wide on a non-ASCII string: the UTF-16LE form is not emitted".to_string(),
                    );
                } else {
                    mapping.sigma_modifiers.push("wide");
                }
            }
            _ => {}
        }
    }
    // Transformations run before the comparison modifier: wide, then base64offset.
    mapping.sigma_modifiers.sort_by_key(|m| match *m {
        "wide" => 0,
        "base64offset" => 1,
        _ => 2,
    });
    mapping
}

fn default_fields(mapping: &Value, ioc_type: &str) -> Vec<String> {
    let logsource = |key: &str| {
        mapping
            .get("logsource")
            .and_then(|l| l.get(key))
            .map(py_str)
            .unwrap_or_default()
    };
    let fallback = || {
        vec![mapping
            .get("fallback_field")
            .map_or_else(|| "message".to_string(), py_str)]
    };
    match ioc_type {
        "user_agent" if logsource("category") == "proxy" => {
            vec!["c-useragent".into(), "UserAgent".into()]
        }
        "user_agent" => vec!["CommandLine".into()],
        "named_pipe" if logsource("product") == "windows" && logsource("service") == "sysmon" => {
            vec!["PipeName".into(), "CommandLine".into()]
        }
        _ => fallback(),
    }
}

fn select_fields(mapping: &Value, ioc_type: &str) -> (Vec<String>, String) {
    if let Some(Value::Object(spec)) = mapping.get("mappings").and_then(|m| m.get(ioc_type)) {
        if let Some(fields) = spec.get("fields").filter(|f| truthy(f)) {
            let fields = match fields {
                Value::Array(items) => items.iter().map(py_str).collect(),
                other => vec![py_str(other)],
            };
            return (
                fields,
                spec.get("op")
                    .map_or_else(|| "contains".to_string(), py_str),
            );
        }
    }
    (default_fields(mapping, ioc_type), "contains".to_string())
}

fn mitre_tags(meta: &Map<String, Value>) -> Vec<String> {
    let blob = meta.values().map(py_str).collect::<Vec<_>>().join(" ");
    let mut tags: Vec<String> = Vec::new();
    for technique in MITRE_RE.find_iter(&blob) {
        let tag = format!("attack.{}", technique.as_str().to_lowercase());
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    tags
}

fn selection_key(field: &str, op: &str, ptype: &str, mapping: &PatternMapping) -> String {
    if ptype == "regex" {
        let mut key = format!("{field}|re");
        for modifier in &mapping.sigma_modifiers {
            key.push('|');
            key.push_str(modifier);
        }
        return key;
    }
    let mut key = field.to_string();
    for modifier in &mapping.sigma_modifiers {
        key.push('|');
        key.push_str(modifier);
    }
    if matches!(op, "contains" | "startswith" | "endswith") {
        key.push('|');
        key.push_str(op);
    }
    key
}

fn add_warning(warnings: &mut Vec<String>, report: &mut Vec<String>, message: String) {
    if !warnings.contains(&message) {
        warnings.push(message.clone());
    }
    report.push(message);
}

fn py_list(items: &[String]) -> String {
    format!(
        "[{}]",
        items
            .iter()
            .map(|i| format!("'{i}'"))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// Rewrite a YARA condition over `$string` references and `and` / `or` /
/// `not` into Sigma's own condition language. `selectors` pairs each string
/// id (`$a`) with the Sigma selection expression that represents it. `None`
/// when the condition uses anything else (a wildcard selector, a count, a
/// filesystem value such as `filesize`, parentheses): the caller then falls
/// back to joining the patterns by the rule's `any` / `all` sense.
fn rewrite_condition(raw: &str, selectors: &[(String, String)]) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || selectors.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "any of them" | "1 of them" => {
            return Some(
                selectors
                    .iter()
                    .map(|(_, expression)| expression.as_str())
                    .collect::<Vec<_>>()
                    .join(" or "),
            );
        }
        "all of them" => {
            return Some(
                selectors
                    .iter()
                    .map(|(_, expression)| expression.as_str())
                    .collect::<Vec<_>>()
                    .join(" and "),
            );
        }
        _ => {}
    }
    let mut terms = Vec::new();
    for token in trimmed.split_whitespace() {
        let keyword = token.to_ascii_lowercase();
        if matches!(keyword.as_str(), "and" | "or" | "not") {
            terms.push(keyword);
        } else {
            let (_, selector) = selectors.iter().find(|(id, _)| id == token)?;
            terms.push(selector.clone());
        }
    }
    Some(terms.join(" "))
}

/// Whether `parsed.condition_raw` is one the emitter can express exactly.
pub fn condition_exact(parsed: &crate::parser::ParsedRule) -> bool {
    let selectors: Vec<(String, String)> = parsed
        .strings
        .iter()
        .map(|s| (s.id.clone(), s.id.clone()))
        .collect();
    rewrite_condition(&parsed.condition_raw, &selectors).is_some()
}

/// Return `(sigma_rule, report)`.
pub fn emit_sigma(parsed: &ParsedRule, mapping: &Value) -> (Value, Vec<String>) {
    let mut report: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut detection = Map::new();
    let mut selectors: Vec<(String, String)> = Vec::new();

    for (idx, entry) in parsed.strings.iter().enumerate() {
        let pattern = &entry.value;
        let ioc_type = match entry.kind.as_str() {
            "hex" => {
                let msg = format!(
                    "Hex pattern #{} needs manual review; Sigma cannot match raw bytes directly.",
                    idx + 1
                );
                add_warning(&mut warnings, &mut report, msg);
                "hash"
            }
            "regex" => {
                let msg = format!(
                    "Regex pattern '{pattern}' mapped with |re modifier; backend support may vary."
                );
                add_warning(&mut warnings, &mut report, msg);
                "generic"
            }
            _ => classify_pattern(pattern),
        };

        let pattern_mapping = map_pattern(entry);
        if !pattern_mapping.unmapped.is_empty() {
            let msg = format!(
                "Modifiers {} on pattern '{pattern}' cannot be mapped to Sigma; review the selection.",
                pattern_mapping.unmapped.join(", ")
            );
            add_warning(&mut warnings, &mut report, msg);
        }
        for note in &pattern_mapping.approximate {
            add_warning(
                &mut warnings,
                &mut report,
                format!("Pattern '{pattern}': {note}."),
            );
        }

        let (fields, op) = select_fields(mapping, ioc_type);
        let mut group_names: Vec<String> = Vec::new();
        for (field_idx, field) in fields.iter().enumerate() {
            let sel_name = if fields.len() > 1 {
                format!("sel{}_{}", idx + 1, field_idx + 1)
            } else {
                format!("sel{}", idx + 1)
            };
            detection.insert(
                sel_name.clone(),
                json!({ selection_key(field, &op, &entry.kind, &pattern_mapping): pattern }),
            );
            group_names.push(sel_name);
        }
        // `1 of selN_*` instead of `(selN_1 or selN_2)`: pySigma 0.11 crashes on parenthesised groups.
        let selector = match group_names.len() {
            0 => String::new(),
            1 => group_names.remove(0),
            _ => format!("1 of sel{}_*", idx + 1),
        };
        selectors.push((entry.id.clone(), selector));
        report.push(format!(
            "Pattern '{pattern}' -> {ioc_type} -> fields {} (op: {op}).",
            py_list(&fields)
        ));
    }

    let mut condition_approximate = false;
    if selectors.is_empty() {
        add_warning(
            &mut warnings,
            &mut report,
            "No usable patterns extracted; review the source rule.".into(),
        );
        detection.insert("condition".into(), "selection".into());
    } else if let Some(condition) = rewrite_condition(&parsed.condition_raw, &selectors) {
        detection.insert("condition".into(), condition.into());
    } else {
        condition_approximate = true;
        let joiner = if parsed.cond_type == "all" {
            " and "
        } else {
            " or "
        };
        let joined = selectors
            .iter()
            .map(|(_, expression)| expression.as_str())
            .collect::<Vec<_>>()
            .join(joiner);
        detection.insert("condition".into(), joined.into());
        let msg = if COMPLEX_CONDITION_RE.is_match(&parsed.condition_raw) {
            format!(
                "Complex YARA condition preserved only approximately: {}",
                parsed.condition_raw
            )
        } else {
            format!(
                "YARA condition preserved only approximately: {}",
                parsed.condition_raw
            )
        };
        add_warning(&mut warnings, &mut report, msg);
    }

    // Quality score.
    let mut score: i64 = 100;
    if parsed.strings.is_empty() {
        score -= 70;
    }
    let complex_patterns = parsed
        .strings
        .iter()
        .filter(|s| s.kind == "hex" || s.kind == "regex")
        .count() as i64;
    score -= (complex_patterns * 15).min(40);
    score -= (warnings.len() as i64 * 5).min(25);
    if COMPLEX_CONDITION_RE.is_match(&parsed.condition_raw) {
        score -= 20;
    } else if condition_approximate {
        score -= 10;
    }
    let score = score.clamp(0, 100);
    let label = if score >= 80 {
        "high"
    } else if score >= 55 {
        "medium"
    } else {
        "low"
    };
    let review_required = score < 80 || !warnings.is_empty();
    report.push(format!("Conversion confidence: {label} ({score}/100)."));

    let meta = &parsed.meta;
    let first_truthy = |keys: &[&str]| {
        keys.iter()
            .find_map(|k| meta.get(*k).filter(|v| truthy(v)).cloned())
    };
    let mut tags = mitre_tags(meta);
    tags.extend(parsed.tags.iter().map(|t| format!("yara.{t}")));
    let references: Vec<Value> = ["reference", "ref", "url"]
        .iter()
        .filter_map(|k| meta.get(*k).filter(|v| truthy(v)).cloned())
        .collect();

    let rule = json!({
        "title": first_truthy(&["title", "description"]).unwrap_or_else(|| parsed.name.clone().into()),
        "id": uuid::Uuid::new_v4().to_string(),
        "status": "experimental",
        "description": first_truthy(&["description"]).unwrap_or_else(|| format!("Converted from YARA rule {}", parsed.name).into()),
        "author": meta.get("author").cloned().unwrap_or_else(|| "yar2sig".into()),
        "date": meta.get("date").cloned().unwrap_or_else(|| chrono::Local::now().format("%Y/%m/%d").to_string().into()),
        "references": references,
        "tags": tags,
        "logsource": mapping.get("logsource").cloned().unwrap_or_else(|| json!({"category": "process_creation", "product": "windows"})),
        "detection": detection,
        "falsepositives": ["Unknown - review generated rule before deployment."],
        "level": meta.get("level").cloned().unwrap_or_else(|| "medium".into()),
        "x_yar2sig": {
            "source_rule": parsed.name,
            "confidence": label,
            "confidence_score": score,
            "review_required": review_required,
            "warnings": warnings,
        },
    });
    (rule, report)
}

/// Reshape an emitted rule into the Detection-Rules repository layout: template key order,
/// `modified` and `fields` added, the `x_yar2sig` block dropped, and at least one
/// `attack.tNNNN` tag (from the rule or `techniques`), which that repository's lint requires.
pub fn to_detection_rules(rule: &Value, techniques: &[String]) -> Result<Value, Error> {
    let mut tags: Vec<String> = rule
        .get("tags")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(py_str).collect())
        .unwrap_or_default();
    for technique in techniques {
        let tag = format!("attack.{}", technique.trim().to_lowercase());
        if !ATTACK_TECHNIQUE_TAG_RE.is_match(&tag) {
            return Err(Error(format!(
                "not a MITRE ATT&CK technique ID: '{technique}' (expected e.g. T1059 or T1059.001)"
            )));
        }
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    if !tags.iter().any(|t| ATTACK_TECHNIQUE_TAG_RE.is_match(t)) {
        return Err(Error("no MITRE ATT&CK technique tag; put the technique ID in the YARA meta or pass --attack T1059".into()));
    }

    let mut fields: Vec<String> = Vec::new();
    if let Some(Value::Object(detection)) = rule.get("detection") {
        for selection in detection.values() {
            if let Value::Object(selection) = selection {
                for key in selection.keys() {
                    let field = key.split('|').next().unwrap_or_default().to_string();
                    if !fields.contains(&field) {
                        fields.push(field);
                    }
                }
            }
        }
    }

    let mut out = rule.as_object().cloned().unwrap_or_default();
    out.insert(
        "modified".into(),
        out.get("date").cloned().unwrap_or(Value::Null),
    );
    out.insert("fields".into(), fields.into());
    out.insert("tags".into(), tags.into());
    out.remove("x_yar2sig");
    let ordered: Map<String, Value> = DETECTION_RULES_ORDER
        .iter()
        .filter_map(|k| out.get(*k).map(|v| (k.to_string(), v.clone())))
        .collect();
    Ok(Value::Object(ordered))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{convert, load_mapping};

    const BASIC: &str = r#"
rule TestRule : malware {
  meta:
    author = "tester"
    description = "test desc"
    reference = "T1059.003"
  strings:
    $a = "cmd.exe /c"
    $url = "http://evil.example.com/x"
    $ip = "10.0.0.5"
    $h = "44d88612fea8a8f36de82e1278abb02f"
  condition:
    any of them
}
"#;

    #[test]
    fn convert_and_tags() {
        let (rule, report) = convert(BASIC, "sysmon").unwrap();
        assert_eq!(rule["title"], "test desc");
        assert!(rule["tags"]
            .as_array()
            .unwrap()
            .contains(&json!("attack.t1059.003")));
        assert!(rule["tags"]
            .as_array()
            .unwrap()
            .contains(&json!("yara.malware")));
        assert!(truthy(&rule["detection"]["condition"]));
        assert!(
            ["high", "medium", "low"].contains(&rule["x_yar2sig"]["confidence"].as_str().unwrap())
        );
        assert!(report.len() >= 4);
        assert_eq!(
            rule["detection"]["sel3"],
            json!({"DestinationIp": "10.0.0.5"})
        );
        assert_eq!(rule["author"], "tester");
        assert_eq!(rule["level"], "medium");
        assert_eq!(rule["references"], json!(["T1059.003"]));
        let keys: Vec<&String> = rule.as_object().unwrap().keys().collect();
        assert_eq!(keys[0], "title");
        assert_eq!(keys[keys.len() - 1], "x_yar2sig");
    }

    #[test]
    fn uses_all_mapped_fields() {
        let (rule, _) = convert("rule UrlRule {\n strings:\n  $url = \"http://evil.example.com/path\"\n condition:\n  $url\n}", "sysmon").unwrap();
        assert_eq!(rule["detection"]["condition"], "1 of sel1_*");
        assert!(rule["detection"]["sel1_1"].get("Image|contains").is_some());
        assert!(rule["detection"]["sel1_2"]
            .get("CommandLine|contains")
            .is_some());
    }

    #[test]
    fn complex_condition_lowers_confidence() {
        let (rule, report) = convert(
            "rule Complex {\n strings:\n  $a1 = \"rundll32.exe\"\n  $a2 = \"regsvr32.exe\"\n  $b = /powershell\\s+-enc/\n condition:\n  1 of ($a*) and $b\n}",
            "sysmon",
        )
        .unwrap();
        assert_eq!(rule["x_yar2sig"]["review_required"], true);
        assert!(report.iter().any(|l| l.contains("Complex YARA condition")));
        assert_eq!(
            rule["detection"]["sel3"],
            json!({"CommandLine|re": "powershell\\s+-enc"})
        );
    }

    #[test]
    fn empty_rule_and_hex_and_review_modifiers() {
        let (rule, report) = convert("rule Empty { condition: true }", "sysmon").unwrap();
        assert_eq!(rule["detection"]["condition"], "selection");
        assert_eq!(rule["x_yar2sig"]["confidence"], "low");
        assert!(report.iter().any(|l| l.contains("No usable patterns")));
        assert_eq!(rule["title"], "Empty");
        assert_eq!(rule["description"], "Converted from YARA rule Empty");

        let (rule, report) =
            convert("rule H {\n strings:\n  $h = { 4D 5A }\n  $w = \"abc\" wide xor\n condition: all of them\n}", "winsec").unwrap();
        assert!(report.iter().any(|l| l.contains("Hex pattern #1")));
        assert!(report
            .iter()
            .any(|l| l.contains("Modifiers xor on pattern 'abc'")));
        assert_eq!(rule["detection"]["condition"], "sel1 and sel2");
        assert_eq!(
            rule["logsource"],
            load_mapping("winsec").unwrap()["logsource"]
        );
    }

    #[test]
    fn modifiers_map_to_sigma_and_unmapped_ones_warn() {
        let (rule, report) = convert(
            "rule M {\n strings:\n  $w = \"powershell\" wide\n  $n = \"hidden window\" nocase\n  $b = \"dGVzdA==\" base64\n  $f = \"eval(\" fullword\n condition:\n  all of them\n}",
            "sysmon",
        )
        .unwrap();
        assert_eq!(
            rule["detection"]["sel1"],
            json!({"CommandLine|wide|contains": "powershell"})
        );
        assert_eq!(
            rule["detection"]["sel2"],
            json!({"CommandLine|contains": "hidden window"})
        );
        assert_eq!(
            rule["detection"]["sel3"],
            json!({"CommandLine|base64offset|contains": "dGVzdA=="})
        );
        assert_eq!(
            rule["detection"]["sel4"],
            json!({"CommandLine|contains": "eval("})
        );
        assert!(report
            .iter()
            .any(|l| l.contains("Modifiers fullword on pattern 'eval('")));
        // `all of them` is rewritten to the exact Sigma condition.
        assert_eq!(
            rule["detection"]["condition"],
            "sel1 and sel2 and sel3 and sel4"
        );
        assert!(!report
            .iter()
            .any(|l| l.contains("condition preserved only approximately")));

        // A custom base64 alphabet has no Sigma equivalent.
        let (rule, report) = convert(
            "rule Custom {\n strings:\n  $a = \"abc\" base64(\"ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210+/\") nocase\n condition:\n  $a\n}",
            "sysmon",
        )
        .unwrap();
        assert_eq!(
            rule["detection"]["sel1"],
            json!({"CommandLine|contains": "abc"})
        );
        assert!(report
            .iter()
            .any(|l| l.contains("base64(custom alphabet) on pattern 'abc'")));
    }

    #[test]
    fn regex_flags_and_flat_boolean_conditions_are_preserved() {
        let (rule, report) = convert(
            "rule B {\n strings:\n  $a = \"rundll32\"\n  $b = /powershell\\s+-enc/i\n  $c = /foo\\.bar/s\n condition:\n  $a and not $b and $c\n}",
            "sysmon",
        )
        .unwrap();
        assert_eq!(
            rule["detection"]["sel2"],
            json!({"CommandLine|re|i": "powershell\\s+-enc"})
        );
        assert_eq!(
            rule["detection"]["sel3"],
            json!({"CommandLine|re|s": "foo\\.bar"})
        );
        assert_eq!(rule["detection"]["condition"], "sel1 and not sel2 and sel3");
        assert!(!report
            .iter()
            .any(|l| l.contains("condition preserved only approximately")));

        // Multi-field selections keep their `1 of selN_*` group inside a
        // rewritten condition.
        let (rule, _) = convert(
            "rule T {\n strings:\n  $a = \"http://evil.example/x\"\n  $b = \"hidden window\"\n condition:\n  $a and $b\n}",
            "sysmon",
        )
        .unwrap();
        assert_eq!(rule["detection"]["condition"], "1 of sel1_* and sel2");

        // Parentheses are outside the exact subset: the emitted condition is
        // approximate and the warning says so.
        let (rule, report) = convert(
            "rule P {\n strings:\n  $a = \"alpha\"\n  $b = \"beta\"\n  $c = \"gamma\"\n condition:\n  $a and ($b or $c)\n}",
            "sysmon",
        )
        .unwrap();
        assert!(report
            .iter()
            .any(|l| l.contains("YARA condition preserved only approximately")));
        assert_eq!(rule["x_yar2sig"]["review_required"], true);
    }

    #[test]
    fn default_fields_depend_on_pipeline() {
        let (rule, _) = convert(
            "rule P { strings: $p = \"\\\\\\\\.\\\\pipe\\\\x\" condition: $p }",
            "sysmon",
        )
        .unwrap();
        assert_eq!(rule["detection"]["condition"], "1 of sel1_*");
        assert!(rule["detection"]["sel1_1"]
            .get("PipeName|contains")
            .is_some());
        let (rule, _) = convert(
            "rule U { strings: $u = \"Mozilla/5.0\" condition: $u }",
            "proxy",
        )
        .unwrap();
        assert!(rule["detection"]["sel1_1"]
            .get("c-useragent|contains")
            .is_some());
        let (rule, _) = convert(
            "rule U { strings: $u = \"Mozilla/5.0\" condition: $u }",
            "linux",
        )
        .unwrap();
        assert!(rule["detection"]["sel1"]
            .get("CommandLine|contains")
            .is_some());
    }

    const WITH_TECHNIQUE: &str = r#"
rule Dropper : malware {
  meta:
    description = "drops a payload"
    reference = "https://attack.mitre.org/techniques/T1059/003/ T1059.003"
  strings:
    $a = "cmd.exe /c"
    $url = "http://evil.example.com/x"
  condition:
    all of them
}
"#;

    #[test]
    fn detection_rules_layout() {
        let (rule, _) = convert(WITH_TECHNIQUE, "sysmon").unwrap();
        let out = to_detection_rules(&rule, &[]).unwrap();
        let keys: Vec<&str> = out
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let expected: Vec<&str> = DETECTION_RULES_ORDER
            .iter()
            .copied()
            .filter(|k| out.get(*k).is_some())
            .collect();
        assert_eq!(keys, expected);
        assert_eq!(out["modified"], out["date"]);
        assert!(out.get("x_yar2sig").is_none());
        let fields = out["fields"].as_array().unwrap();
        assert!(
            fields.contains(&json!("CommandLine"))
                && fields.iter().all(|f| !f.as_str().unwrap().contains('|'))
        );
        let tags = out["tags"].as_array().unwrap();
        assert!(tags.contains(&json!("attack.t1059.003")) && tags.contains(&json!("yara.malware")));
        assert!(rule.get("x_yar2sig").is_some()); // input untouched

        let no_technique = WITH_TECHNIQUE.replace(
            "reference = \"https://attack.mitre.org/techniques/T1059/003/ T1059.003\"",
            "author = \"x\"",
        );
        let (rule, _) = convert(&no_technique, "sysmon").unwrap();
        assert!(to_detection_rules(&rule, &[])
            .unwrap_err()
            .0
            .contains("no MITRE ATT&CK technique"));
        let out = to_detection_rules(
            &rule,
            &["T1059".into(), " t1059.001 ".into(), "T1059".into()],
        )
        .unwrap();
        let tags = out["tags"].as_array().unwrap();
        assert_eq!(
            &tags[tags.len() - 2..],
            &[json!("attack.t1059"), json!("attack.t1059.001")]
        );
        assert!(to_detection_rules(&rule, &["1059".into()])
            .unwrap_err()
            .0
            .contains("not a MITRE ATT&CK technique"));
    }
}
