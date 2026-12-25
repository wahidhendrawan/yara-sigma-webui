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
    Regex::new(
        r"(?i)\b\d+\s+of\b|\$[A-Za-z0-9_]*\*|for\s+any|for\s+all|#\s*[A-Za-z_]|@\s*[A-Za-z_]|!\s*[A-Za-z_]|\bfilesize\b|\bat\b|\bin\b|\b(?:uint|int)(?:8|16|32)(?:be|le)?\s*\(|\bentrypoint\b|\bmatches\b",
    )
    .unwrap()
});
/// A count quantifier (`2 of them`, `2 of ($a*)`) means "at least N" in YARA
/// and is expanded into the OR of every N-combination. Cap the expansion so a
/// large selector set stays a small, readable condition.
const MAX_COUNT_EXPANSION_TERMS: usize = 64;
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
    /// Modifiers for the Sigma field key: `wide`, `base64offset` and `cased`
    /// before `contains`; regex flags (`i`, `m`, `s`) after `re`.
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
/// modifier. A plain YARA text string is case-sensitive, so a pattern with at
/// least one cased letter gets Sigma's `|cased`; patterns made only of digits
/// or punctuation carry no case and need no modifier. `wide`, `base64` and
/// `base64wide` map to `wide` / `base64offset`; `xor`, `fullword` and a custom
/// base64 alphabet have no Sigma equivalent. A regex carries `i`, `m` and `s`
/// flags (regexes are case-sensitive unless `i`). A hex pattern has no
/// byte-level equivalent.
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
    // YARA text strings are case-sensitive by default; Sigma's default is
    // case-insensitive. Only emit `cased` when a letter could change case.
    if !has("nocase")
        && entry
            .value
            .chars()
            .any(|c| c.is_uppercase() || c.is_lowercase())
    {
        mapping.sigma_modifiers.push("cased");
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

/// Escape literal text for a Sigma string value. Sigma treats `*` and `?` as
/// wildcards and `\` as the escape character, so a YARA text pattern switching
/// to Sigma must escape all three to keep matching the same bytes.
fn sigma_escape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if matches!(c, '\\' | '*' | '?') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConditionToken {
    And,
    Or,
    Not,
    LParen,
    RParen,
    Comma,
    StringId(String),
    Number(usize),
    /// Lower-cased keyword or identifier other than `and` / `or` / `not`.
    Word(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConditionExpr {
    Atom(String),
    Not(Box<ConditionExpr>),
    And(Vec<ConditionExpr>),
    Or(Vec<ConditionExpr>),
}

impl ConditionExpr {
    fn render(&self) -> String {
        match self {
            Self::Atom(atom) => atom.clone(),
            Self::Not(inner) => match inner.as_ref() {
                Self::And(_) | Self::Or(_) | Self::Not(_) => format!("not ({})", inner.render()),
                Self::Atom(_) => format!("not {}", inner.render()),
            },
            Self::And(items) => items
                .iter()
                .map(|item| match item {
                    Self::Or(_) => format!("({})", item.render()),
                    _ => item.render(),
                })
                .collect::<Vec<_>>()
                .join(" and "),
            Self::Or(items) => items
                .iter()
                .map(|item| match item {
                    Self::And(_) => format!("({})", item.render()),
                    _ => item.render(),
                })
                .collect::<Vec<_>>()
                .join(" or "),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum ConditionQuantifier {
    All,
    AtLeast(usize),
}

fn tokenize_condition(raw: &str) -> Option<Vec<ConditionToken>> {
    let chars: Vec<char> = raw.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '(' => {
                tokens.push(ConditionToken::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(ConditionToken::RParen);
                i += 1;
            }
            ',' => {
                tokens.push(ConditionToken::Comma);
                i += 1;
            }
            '$' => {
                let start = i;
                i += 1;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let has_name = i > start + 1;
                let mut has_star = false;
                if i < chars.len() && chars[i] == '*' {
                    has_star = true;
                    i += 1;
                }
                if !has_name && !has_star {
                    return None;
                }
                tokens.push(ConditionToken::StringId(chars[start..i].iter().collect()));
            }
            c if c.is_ascii_alphanumeric() || c == '_' => {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                if word.chars().all(|c| c.is_ascii_digit()) {
                    tokens.push(ConditionToken::Number(word.parse::<usize>().ok()?));
                } else {
                    let lower = word.to_ascii_lowercase();
                    tokens.push(match lower.as_str() {
                        "and" => ConditionToken::And,
                        "or" => ConditionToken::Or,
                        "not" => ConditionToken::Not,
                        _ => ConditionToken::Word(lower),
                    });
                }
            }
            _ => return None,
        }
    }
    Some(tokens)
}

/// Whether a YARA string-set pattern (`$a`, `$a*`, `$*`) matches a selector id.
fn pattern_matches(pattern: &str, id: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => !prefix.contains('*') && id.starts_with(prefix),
        None => id == pattern,
    }
}

fn combinations_count(n: usize, k: usize) -> Option<usize> {
    let k = k.min(n - k);
    let mut result: u128 = 1;
    for i in 1..=k {
        result = result.checked_mul((n - k + i) as u128)?;
        result /= i as u128;
        if result > MAX_COUNT_EXPANSION_TERMS as u128 {
            return None;
        }
    }
    Some(result as usize)
}

fn combinations(
    n: usize,
    k: usize,
    start: usize,
    current: &mut Vec<usize>,
    out: &mut Vec<Vec<usize>>,
) {
    if current.len() == k {
        out.push(current.clone());
        return;
    }
    let remaining = k - current.len();
    for index in start..=n - remaining {
        current.push(index);
        combinations(n, k, index + 1, current, out);
        current.pop();
    }
}

struct ConditionParser<'a> {
    tokens: Vec<ConditionToken>,
    pos: usize,
    selectors: &'a [(String, String)],
}

impl<'a> ConditionParser<'a> {
    fn peek(&self) -> Option<&ConditionToken> {
        self.tokens.get(self.pos)
    }

    fn expect_word(&mut self, expected: &str) -> Option<()> {
        match self.peek() {
            Some(ConditionToken::Word(word)) if word == expected => {
                self.pos += 1;
                Some(())
            }
            _ => None,
        }
    }

    fn exact_selector(&self, id: &str) -> Option<&'a str> {
        if id.contains('*') {
            return None;
        }
        self.selectors
            .iter()
            .find(|(selector_id, _)| selector_id == id)
            .map(|(_, expression)| expression.as_str())
    }

    fn parse_quantifier(&mut self) -> Option<ConditionQuantifier> {
        match self.peek()?.clone() {
            ConditionToken::Word(word) if word == "any" => {
                self.pos += 1;
                Some(ConditionQuantifier::AtLeast(1))
            }
            ConditionToken::Word(word) if word == "all" => {
                self.pos += 1;
                Some(ConditionQuantifier::All)
            }
            ConditionToken::Number(number) => {
                self.pos += 1;
                Some(ConditionQuantifier::AtLeast(number))
            }
            _ => None,
        }
    }

    fn parse_of_selectors(&mut self) -> Option<Vec<usize>> {
        let patterns: Vec<String> = if self.expect_word("them").is_some() {
            vec!["$*".to_string()]
        } else if matches!(self.peek(), Some(ConditionToken::LParen)) {
            self.pos += 1;
            let mut patterns = Vec::new();
            loop {
                match self.tokens.get(self.pos).cloned()? {
                    ConditionToken::StringId(id) => {
                        self.pos += 1;
                        patterns.push(id);
                    }
                    _ => return None,
                }
                match self.tokens.get(self.pos).cloned()? {
                    ConditionToken::Comma => self.pos += 1,
                    ConditionToken::RParen => {
                        self.pos += 1;
                        break;
                    }
                    _ => return None,
                }
            }
            patterns
        } else {
            match self.tokens.get(self.pos).cloned()? {
                ConditionToken::StringId(id) => {
                    self.pos += 1;
                    vec![id]
                }
                _ => return None,
            }
        };
        Some(
            self.selectors
                .iter()
                .enumerate()
                .filter(|(_, (id, _))| patterns.iter().any(|pattern| pattern_matches(pattern, id)))
                .map(|(index, _)| index)
                .collect(),
        )
    }

    fn quantifier_expr(
        &self,
        quantifier: ConditionQuantifier,
        indices: Vec<usize>,
    ) -> Option<ConditionExpr> {
        let count = indices.len();
        if count == 0 {
            return None;
        }
        let needed = match quantifier {
            ConditionQuantifier::All => count,
            ConditionQuantifier::AtLeast(needed) => needed,
        };
        if needed == 0 || needed > count {
            return None;
        }
        let terms: Vec<ConditionExpr> = indices
            .iter()
            .map(|index| ConditionExpr::Atom(self.selectors[*index].1.clone()))
            .collect();
        if needed == 1 {
            return Some(if terms.len() == 1 {
                terms.into_iter().next().unwrap()
            } else {
                ConditionExpr::Or(terms)
            });
        }
        if needed == count {
            return Some(if terms.len() == 1 {
                terms.into_iter().next().unwrap()
            } else {
                ConditionExpr::And(terms)
            });
        }
        combinations_count(count, needed)?;
        let mut combinations_out = Vec::new();
        combinations(count, needed, 0, &mut Vec::new(), &mut combinations_out);
        Some(ConditionExpr::Or(
            combinations_out
                .into_iter()
                .map(|group| {
                    ConditionExpr::And(
                        group
                            .into_iter()
                            .map(|position| {
                                ConditionExpr::Atom(self.selectors[indices[position]].1.clone())
                            })
                            .collect(),
                    )
                })
                .collect(),
        ))
    }

    fn parse_primary(&mut self) -> Option<ConditionExpr> {
        match self.peek()?.clone() {
            ConditionToken::LParen => {
                self.pos += 1;
                let expression = self.parse_or()?;
                if !matches!(self.peek(), Some(ConditionToken::RParen)) {
                    return None;
                }
                self.pos += 1;
                Some(expression)
            }
            ConditionToken::StringId(id) => {
                self.pos += 1;
                let expression = self.exact_selector(&id)?;
                Some(ConditionExpr::Atom(expression.to_string()))
            }
            ConditionToken::Word(word) if matches!(word.as_str(), "any" | "all") => {
                let quantifier = self.parse_quantifier()?;
                self.expect_word("of")?;
                let indices = self.parse_of_selectors()?;
                self.quantifier_expr(quantifier, indices)
            }
            ConditionToken::Number(_) => {
                let quantifier = self.parse_quantifier()?;
                self.expect_word("of")?;
                let indices = self.parse_of_selectors()?;
                self.quantifier_expr(quantifier, indices)
            }
            _ => None,
        }
    }

    fn parse_not(&mut self) -> Option<ConditionExpr> {
        if matches!(self.peek(), Some(ConditionToken::Not)) {
            self.pos += 1;
            let inner = self.parse_not()?;
            Some(ConditionExpr::Not(Box::new(inner)))
        } else {
            self.parse_primary()
        }
    }

    fn parse_and(&mut self) -> Option<ConditionExpr> {
        let mut items = vec![self.parse_not()?];
        while matches!(self.peek(), Some(ConditionToken::And)) {
            self.pos += 1;
            items.push(self.parse_not()?);
        }
        Some(if items.len() == 1 {
            items.pop().unwrap()
        } else {
            ConditionExpr::And(items)
        })
    }

    fn parse_or(&mut self) -> Option<ConditionExpr> {
        let mut items = vec![self.parse_and()?];
        while matches!(self.peek(), Some(ConditionToken::Or)) {
            self.pos += 1;
            items.push(self.parse_and()?);
        }
        Some(if items.len() == 1 {
            items.pop().unwrap()
        } else {
            ConditionExpr::Or(items)
        })
    }

    fn parse(mut self) -> Option<String> {
        let expression = self.parse_or()?;
        if self.pos != self.tokens.len() {
            return None;
        }
        Some(expression.render())
    }
}

/// Rewrite a YARA condition over `$string` references into Sigma's condition
/// language. Supported: `and`, `or`, `not`, parentheses, `any` / `all` / `N`
/// `of them`, and `of` selector sets with `*` wildcards (`1 of ($a*)`,
/// `2 of ($a, $b)`). `N of ...` means "at least N" and becomes the OR of every
/// N-combination when that stays within [`MAX_COUNT_EXPANSION_TERMS`].
/// `selectors` pairs each string id (`$a`) with the Sigma selection expression
/// that represents it. `None` when the condition uses anything else (`#count`,
/// `at`, `in`, `filesize`, integer reads, loops, `matches`): the caller then
/// falls back to joining the patterns by the rule's `any` / `all` sense.
fn rewrite_condition(raw: &str, selectors: &[(String, String)]) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || selectors.is_empty() {
        return None;
    }
    let tokens = tokenize_condition(trimmed)?;
    ConditionParser {
        tokens,
        pos: 0,
        selectors,
    }
    .parse()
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
        // Regex values are already a regex dialect; only literal text needs
        // Sigma wildcard/escape handling.
        let sigma_value = if entry.kind == "text" {
            sigma_escape_text(pattern)
        } else {
            pattern.clone()
        };
        let mut group_names: Vec<String> = Vec::new();
        for (field_idx, field) in fields.iter().enumerate() {
            let sel_name = if fields.len() > 1 {
                format!("sel{}_{}", idx + 1, field_idx + 1)
            } else {
                format!("sel{}", idx + 1)
            };
            detection.insert(
                sel_name.clone(),
                json!({ selection_key(field, &op, &entry.kind, &pattern_mapping): sigma_value }),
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
    if condition_approximate {
        if COMPLEX_CONDITION_RE.is_match(&parsed.condition_raw) {
            score -= 20;
        } else {
            score -= 10;
        }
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
        assert!(rule["detection"]["sel1_1"]
            .get("Image|cased|contains")
            .is_some());
        assert!(rule["detection"]["sel1_2"]
            .get("CommandLine|cased|contains")
            .is_some());
    }

    #[test]
    fn wildcard_selector_and_regex_condition_is_exact() {
        let (rule, report) = convert(
            "rule Complex {\n strings:\n  $a1 = \"alpha\"\n  $a2 = \"beta\"\n  $b = /powershell\\s+-enc/\n condition:\n  1 of ($a*) and $b\n}",
            "sysmon",
        )
        .unwrap();
        assert_eq!(rule["detection"]["condition"], "(sel1 or sel2) and sel3");
        assert_eq!(
            rule["detection"]["sel3"],
            json!({"CommandLine|re": "powershell\\s+-enc"})
        );
        // The regex warning still requires review, but the condition is exact.
        assert_eq!(rule["x_yar2sig"]["review_required"], true);
        assert!(!report
            .iter()
            .any(|l| l.contains("condition preserved only approximately")));
    }

    #[test]
    fn unsupported_condition_lowers_confidence() {
        let (rule, report) = convert(
            "rule Count {\n strings:\n  $a = \"alpha\"\n  $b = \"beta\"\n condition:\n  #a > 1 and $b\n}",
            "sysmon",
        )
        .unwrap();
        assert_eq!(rule["x_yar2sig"]["review_required"], true);
        assert!(report.iter().any(|l| l.contains("Complex YARA condition")));
        assert_eq!(rule["detection"]["condition"], "sel1 or sel2");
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
            json!({"CommandLine|wide|cased|contains": "powershell"})
        );
        assert_eq!(
            rule["detection"]["sel2"],
            json!({"CommandLine|contains": "hidden window"})
        );
        assert_eq!(
            rule["detection"]["sel3"],
            json!({"CommandLine|base64offset|cased|contains": "dGVzdA=="})
        );
        assert_eq!(
            rule["detection"]["sel4"],
            json!({"CommandLine|cased|contains": "eval("})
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

        // Parentheses are rewritten exactly.
        let (rule, report) = convert(
            "rule P {\n strings:\n  $a = \"alpha\"\n  $b = \"beta\"\n  $c = \"gamma\"\n condition:\n  $a and ($b or $c)\n}",
            "sysmon",
        )
        .unwrap();
        assert_eq!(rule["detection"]["condition"], "sel1 and (sel2 or sel3)");
        assert!(!report
            .iter()
            .any(|l| l.contains("condition preserved only approximately")));
        assert_eq!(rule["x_yar2sig"]["review_required"], false);
    }

    #[test]
    fn conditions_with_counts_and_nesting_are_expanded_exactly() {
        // `2 of them` means "at least 2": the OR of every pair.
        let (rule, report) = convert(
            "rule Count {\n strings:\n  $a = \"alpha\"\n  $b = \"beta\"\n  $c = \"gamma\"\n  $d = \"delta\"\n condition:\n  2 of them\n}",
            "sysmon",
        )
        .unwrap();
        assert_eq!(
            rule["detection"]["condition"],
            "(sel1 and sel2) or (sel1 and sel3) or (sel1 and sel4) or (sel2 and sel3) or (sel2 and sel4) or (sel3 and sel4)"
        );
        assert!(!report
            .iter()
            .any(|l| l.contains("condition preserved only approximately")));

        let (rule, _) = convert(
            "rule AllPrefix {\n strings:\n  $a1 = \"alpha\"\n  $a2 = \"beta\"\n  $b = \"gamma\"\n condition:\n  all of ($a*) and $b\n}",
            "sysmon",
        )
        .unwrap();
        assert_eq!(rule["detection"]["condition"], "sel1 and sel2 and sel3");

        // A count over a selector list uses the matched selectors, not the
        // first N selectors of the rule.
        let (rule, _) = convert(
            "rule Tail {\n strings:\n  $a = \"alpha\"\n  $b = \"beta\"\n  $c = \"gamma\"\n  $d = \"delta\"\n  $e = \"epsilon\"\n condition:\n  2 of ($c, $d, $e)\n}",
            "sysmon",
        )
        .unwrap();
        assert_eq!(
            rule["detection"]["condition"],
            "(sel3 and sel4) or (sel3 and sel5) or (sel4 and sel5)"
        );

        let (rule, _) = convert(
            "rule Prefix {\n strings:\n  $a = \"alpha\"\n  $b1 = \"beta\"\n  $b2 = \"gamma\"\n  $b3 = \"delta\"\n condition:\n  2 of ($b*)\n}",
            "sysmon",
        )
        .unwrap();
        assert_eq!(
            rule["detection"]["condition"],
            "(sel2 and sel3) or (sel2 and sel4) or (sel3 and sel4)"
        );

        let (rule, _) = convert(
            "rule Nested {\n strings:\n  $a = \"alpha\"\n  $b = \"beta\"\n  $c = \"gamma\"\n  $d = \"delta\"\n condition:\n  ($a or $b) and not ($c and $d)\n}",
            "sysmon",
        )
        .unwrap();
        assert_eq!(
            rule["detection"]["condition"],
            "(sel1 or sel2) and not (sel3 and sel4)"
        );

        // A construct outside the supported subset still falls back to the
        // rule's any/all sense with a warning.
        let (rule, report) = convert(
            "rule Approx {\n strings:\n  $a = \"alpha\"\n  $b = \"beta\"\n condition:\n  filesize < 1MB and ($a or $b)\n}",
            "sysmon",
        )
        .unwrap();
        assert!(report
            .iter()
            .any(|l| l.contains("condition preserved only approximately")));
        assert_eq!(rule["detection"]["condition"], "sel1 or sel2");
    }

    #[test]
    fn sigma_text_escapes_wildcards_and_backslashes() {
        let (rule, _) = convert(
            r#"rule Escape {
 strings:
  $a = "a*b?c"
  $b = /a*b?c/
  $c = "plain*"
  $d = "foo\\"
 condition:
  all of them
}"#,
            "sysmon",
        )
        .unwrap();
        assert_eq!(
            rule["detection"]["sel1"],
            json!({"CommandLine|cased|contains": "a\\*b\\?c"})
        );
        assert_eq!(
            rule["detection"]["sel2"],
            json!({"CommandLine|re": "a*b?c"})
        );
        assert_eq!(
            rule["detection"]["sel3"],
            json!({"CommandLine|cased|contains": "plain\\*"})
        );
        // A backslash makes the pattern a path, which maps to three fields;
        // every selection carries the escaped backslash.
        assert_eq!(
            rule["detection"]["sel4_1"],
            json!({"Image|cased|contains": "foo\\\\"})
        );
        assert_eq!(
            rule["detection"]["sel4_3"],
            json!({"CommandLine|cased|contains": "foo\\\\"})
        );
        assert_eq!(
            rule["detection"]["condition"],
            "sel1 and sel2 and sel3 and 1 of sel4_*"
        );
    }

    #[test]
    fn case_sensitivity_maps_to_cased_only_when_letters_can_change_case() {
        let (rule, _) = convert(
            r#"rule Case {
 strings:
  $sensitive = "PowerShell"
  $insensitive = "PowerShell" nocase
  $letterless = "10.0.0.5"
  $wide = "cmd.exe" wide
  $regex = /PowerShell/
 condition:
  all of them
}"#,
            "sysmon",
        )
        .unwrap();
        assert_eq!(
            rule["detection"]["sel1"],
            json!({"CommandLine|cased|contains": "PowerShell"})
        );
        assert_eq!(
            rule["detection"]["sel2"],
            json!({"CommandLine|contains": "PowerShell"})
        );
        // Digits and punctuation have no letter case; no modifier is needed.
        assert_eq!(
            rule["detection"]["sel3"],
            json!({"DestinationIp": "10.0.0.5"})
        );
        // `cmd.exe` is a path-like pattern and maps to three fields; every
        // selection carries the transformation and case modifier.
        assert_eq!(
            rule["detection"]["sel4_1"],
            json!({"Image|wide|cased|contains": "cmd.exe"})
        );
        assert_eq!(
            rule["detection"]["sel4_3"],
            json!({"CommandLine|wide|cased|contains": "cmd.exe"})
        );
        // A regex is case-sensitive by default and carries no `|cased`.
        assert_eq!(
            rule["detection"]["sel5"],
            json!({"CommandLine|re": "PowerShell"})
        );
        assert_eq!(
            rule["detection"]["condition"],
            "sel1 and sel2 and sel3 and 1 of sel4_* and sel5"
        );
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
            .get("PipeName|cased|contains")
            .is_some());
        let (rule, _) = convert(
            "rule U { strings: $u = \"Mozilla/5.0\" condition: $u }",
            "proxy",
        )
        .unwrap();
        assert!(rule["detection"]["sel1_1"]
            .get("c-useragent|cased|contains")
            .is_some());
        let (rule, _) = convert(
            "rule U { strings: $u = \"Mozilla/5.0\" condition: $u }",
            "linux",
        )
        .unwrap();
        assert!(rule["detection"]["sel1"]
            .get("CommandLine|cased|contains")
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
