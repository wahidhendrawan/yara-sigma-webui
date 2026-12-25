//! Multi-backend query generation: `sigma-cli` for native conversion when it is on PATH,
//! otherwise a simple escaped wildcard search expression per backend.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use std::{env, fmt, fs, thread};

use serde_json::Value;

pub struct Backend {
    pub id: &'static str,
    pub label: &'static str,
    pub field: &'static str,
    /// sigma-cli target, when native conversion exists.
    pub target: Option<&'static str>,
    /// Fallback query can express case-sensitive matching.
    ///
    /// Kusto has `contains_cs` and QRadar AQL has `LIKE` (vs `ILIKE`). The
    /// remaining fallbacks are case-insensitive search expressions; their
    /// limited query languages have no case-sensitive substring operator.
    pub fallback_case_sensitive: bool,
    /// The native target does not implement Sigma's `|cased` modifier:
    /// remove it before calling sigma-cli so conversion still succeeds.
    ///
    /// The pinned Lucene, Splunk and QRadar AQL backends in `requirements.txt`
    /// raise "Case-sensitive string matching is not supported by backend".
    pub strip_cased_for_native: bool,
}

pub const BACKENDS: [Backend; 7] = [
    Backend {
        id: "elasticsearch",
        label: "Elastic (Lucene/KQL)",
        field: "message",
        target: Some("lucene"),
        fallback_case_sensitive: false,
        strip_cased_for_native: true,
    },
    Backend {
        id: "splunk",
        label: "Splunk SPL",
        field: "_raw",
        target: Some("splunk"),
        fallback_case_sensitive: false,
        strip_cased_for_native: true,
    },
    Backend {
        id: "kusto",
        label: "Microsoft Sentinel / Defender (KQL)",
        field: "ProcessCommandLine",
        target: Some("kusto"),
        fallback_case_sensitive: true,
        // The Kusto plugin is not pinned in requirements.txt; try the rule as
        // emitted and retry without `|cased` if the installed backend rejects it.
        strip_cased_for_native: false,
    },
    Backend {
        id: "qradar",
        label: "IBM QRadar AQL",
        field: "payload",
        target: Some("q_radar_aql"),
        fallback_case_sensitive: true,
        strip_cased_for_native: true,
    },
    Backend {
        id: "carbonblack",
        label: "VMware Carbon Black",
        field: "process_cmdline",
        target: None,
        fallback_case_sensitive: false,
        strip_cased_for_native: false,
    },
    Backend {
        id: "sentinelone",
        label: "SentinelOne Deep Visibility",
        field: "SrcProcCmdLine",
        target: None,
        fallback_case_sensitive: false,
        strip_cased_for_native: false,
    },
    Backend {
        id: "crowdstrike",
        label: "CrowdStrike Falcon",
        field: "CommandLine",
        target: None,
        fallback_case_sensitive: false,
        strip_cased_for_native: false,
    },
];

const SIGMA_TIMEOUT: Duration = Duration::from_secs(30);

/// One pattern handed to fallback query generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryPattern {
    pub value: String,
    /// Match case-sensitively, as YARA text and regex strings do unless they
    /// carry `nocase`. Hex strings have no letter case.
    pub case_sensitive: bool,
}

impl QueryPattern {
    pub fn new(value: impl Into<String>, case_sensitive: bool) -> Self {
        Self {
            value: value.into(),
            case_sensitive,
        }
    }

    /// Case sensitivity from YARA string semantics: text and regex strings
    /// are case-sensitive unless `nocase`; hex strings are byte sequences.
    pub fn from_entry(entry: &crate::parser::StringEntry) -> Self {
        let case_sensitive = match entry.kind.as_str() {
            "text" | "regex" => !entry.modifiers.iter().any(|m| m == "nocase"),
            _ => false,
        };
        Self {
            value: entry.value.clone(),
            case_sensitive,
        }
    }
}

/// Fallback patterns for a parsed rule, preserving YARA case sensitivity.
pub fn patterns_for(parsed: &crate::parser::ParsedRule) -> Vec<QueryPattern> {
    parsed
        .strings
        .iter()
        .map(QueryPattern::from_entry)
        .collect()
}

pub fn backend_ids() -> Vec<&'static str> {
    BACKENDS.iter().map(|b| b.id).collect()
}

pub fn backend(id: &str) -> Option<&'static Backend> {
    BACKENDS.iter().find(|b| b.id == id)
}

/// Every sigma-cli slot is in use; the caller should retry later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendBusy;

impl fmt::Display for BackendBusy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Native query backend is busy, retry shortly")
    }
}

impl std::error::Error for BackendBusy {}

/// `YAR2SIG_SIGMA_CONCURRENCY` (at least 1), or the CPU count when unset or not a number.
pub fn slots_from(value: Option<&str>) -> usize {
    match value.and_then(|v| v.parse::<i64>().ok()) {
        Some(n) => n.max(1) as usize,
        None => thread::available_parallelism().map_or(1, |n| n.get()),
    }
}

// Each `sigma convert` is a separate Python process (up to 30 s); cap them per server process.
static FREE_SLOTS: LazyLock<Mutex<usize>> = LazyLock::new(|| {
    Mutex::new(slots_from(
        env::var("YAR2SIG_SIGMA_CONCURRENCY").ok().as_deref(),
    ))
});

/// One sigma-cli slot, released on drop.
pub struct SlotGuard(());

impl SlotGuard {
    pub fn try_acquire() -> Option<SlotGuard> {
        let mut free = FREE_SLOTS.lock().unwrap_or_else(|e| e.into_inner());
        if *free == 0 {
            return None;
        }
        *free -= 1;
        Some(SlotGuard(()))
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        *FREE_SLOTS.lock().unwrap_or_else(|e| e.into_inner()) += 1;
    }
}

/// `sigma` on PATH (what `shutil.which("sigma")` returns).
pub fn find_sigma() -> Option<PathBuf> {
    let names: &[&str] = if cfg!(windows) {
        &["sigma.exe", "sigma"]
    } else {
        &["sigma"]
    };
    env::split_paths(&env::var_os("PATH")?)
        .flat_map(|dir| names.iter().map(move |name| dir.join(name)))
        .find(|candidate| is_executable(candidate))
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Splunk quoted string: backslash and quote. SPL search strings cannot escape
/// a literal `*` or `?` (`\*` is not an escape in a search expression), so
/// wildcard characters in a YARA value stay search wildcards there.
fn escape_splunk(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Kusto string literal: quotes, backslash and the control characters KQL
/// spells with an escape sequence. A raw newline/tab would break the literal.
fn escape_kusto(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out
}

fn escape_lucene(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        // Lucene query syntax: special characters plus whitespace, which
        // otherwise splits a multi-word value into separate query terms.
        if "+-&|!(){}[]^\"~*?:\\/".contains(c) || c.is_whitespace() {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn escape_qradar_like(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\'', "''")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

fn fallback_query(backend: &Backend, patterns: &[QueryPattern]) -> String {
    let field = backend.field;
    let values: Vec<&QueryPattern> = patterns
        .iter()
        .filter(|p| !p.value.trim().is_empty())
        .collect();
    if values.is_empty() {
        return format!("{field}:*");
    }
    match backend.id {
        "splunk" => values
            .iter()
            .map(|p| format!("{field}=\"*{}*\"", escape_splunk(&p.value)))
            .collect::<Vec<_>>()
            .join(" OR "),
        "kusto" => {
            let conds = values
                .iter()
                .map(|p| {
                    let op = if p.case_sensitive {
                        "contains_cs"
                    } else {
                        "contains"
                    };
                    format!("{field} {op} \"{}\"", escape_kusto(&p.value))
                })
                .collect::<Vec<_>>()
                .join(" or ");
            format!("DeviceProcessEvents | where {conds}")
        }
        "qradar" => {
            let conds = values
                .iter()
                .map(|p| {
                    let op = if p.case_sensitive { "LIKE" } else { "ILIKE" };
                    format!(
                        "\"{field}\" {op} '%{}%' ESCAPE '\\\\'",
                        escape_qradar_like(&p.value)
                    )
                })
                .collect::<Vec<_>>()
                .join(" OR ");
            format!("SELECT * FROM events WHERE {conds}")
        }
        _ => values
            .iter()
            .map(|p| format!("{field}:*{}*", escape_lucene(&p.value)))
            .collect::<Vec<_>>()
            .join(" OR "),
    }
}

/// Remove a `cased` segment from a Sigma selection key
/// (`field|cased|contains` -> `field|contains`).
fn strip_cased_key(key: &str) -> Option<String> {
    let mut parts = key.split('|');
    let field = parts.next()?;
    let modifiers: Vec<&str> = parts.collect();
    if !modifiers.contains(&"cased") {
        return None;
    }
    let mut out = field.to_string();
    for modifier in modifiers.into_iter().filter(|m| *m != "cased") {
        out.push('|');
        out.push_str(modifier);
    }
    Some(out)
}

/// A copy of `rule` without `|cased` modifiers, or `None` when it has none.
fn strip_cased_rule(rule: &Value) -> Option<Value> {
    let detection = rule.get("detection")?.as_object()?;
    let mut changed = false;
    let mut stripped_detection = serde_json::Map::new();
    for (name, selection) in detection {
        let Some(selection_object) = selection.as_object() else {
            stripped_detection.insert(name.clone(), selection.clone());
            continue;
        };
        let mut stripped_selection = serde_json::Map::new();
        for (key, value) in selection_object {
            if name != "condition" {
                if let Some(stripped) = strip_cased_key(key) {
                    changed = true;
                    stripped_selection.insert(stripped, value.clone());
                    continue;
                }
            }
            stripped_selection.insert(key.clone(), value.clone());
        }
        stripped_detection.insert(name.clone(), Value::Object(stripped_selection));
    }
    if !changed {
        return None;
    }
    let mut stripped = rule.clone();
    if let Some(object) = stripped.as_object_mut() {
        object.insert("detection".into(), Value::Object(stripped_detection));
    }
    Some(stripped)
}

fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(text.as_bytes())
}

fn run_sigma(sigma: &Path, target: &str, rule_file: &Path) -> Option<String> {
    let mut command = Command::new(sigma);
    // --without-pipeline: the splunk/qradar backends otherwise refuse rules without a processing pipeline
    command
        .args(["convert", "-t", target, "--without-pipeline"])
        .arg(rule_file);
    run_command(command)
}

fn run_command(mut command: Command) -> Option<String> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + SIGMA_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let out = reader.join().ok()?;
    if !status?.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out);
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// Native targets the installed sigma-cli reports (`sigma list targets`).
///
/// A target can be declared by `Backends` (for example `kusto`) while its
/// plugin is not installed; this tells the fidelity report which targets are
/// actually available instead of assuming every declared target works.
pub fn installed_targets(sigma: &Path) -> Option<Vec<String>> {
    let mut command = Command::new(sigma);
    command.args(["list", "targets"]);
    let output = run_command(command)?;
    let targets: Vec<String> = output
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if !line.starts_with('|') {
                return None;
            }
            let first = line.trim_matches('|').split('|').next()?.trim();
            (!first.is_empty() && first != "Identifier").then(|| first.to_string())
        })
        .collect();
    (!targets.is_empty()).then_some(targets)
}

fn native_query(sigma: &Path, target: &str, rule: &Value) -> Option<String> {
    let path = env::temp_dir().join(format!("yar2sig-{}.yml", uuid::Uuid::new_v4()));
    let yaml = serde_yaml_ng::to_string(rule).ok()?;
    write_private(&path, &yaml).ok()?;
    let result = run_sigma(sigma, target, &path);
    let _ = fs::remove_file(&path);
    result
}

/// Generate a native query for `backend_id`: sigma-cli first when a native target exists and
/// `sigma` is given, then a best-effort escaped wildcard query. `patterns` carry each
/// pattern's YARA case sensitivity so fallbacks use case-sensitive operators where the
/// backend has one (Kusto `contains_cs`, QRadar `LIKE`).
pub fn generate_query_with_patterns(
    sigma: Option<&Path>,
    backend_id: &str,
    rule: &Value,
    patterns: &[QueryPattern],
) -> Result<String, BackendBusy> {
    let Some(backend) = backend(backend_id) else {
        return Ok(format!("# Unknown backend: {backend_id}"));
    };
    if let (Some(target), Some(sigma)) = (backend.target, sigma) {
        let _slot = SlotGuard::try_acquire().ok_or(BackendBusy)?;
        // Backends that do not implement `|cased` get the rule without it
        // before the first attempt; the rest are tried as emitted and retried
        // without `|cased` only when conversion fails.
        let stripped = strip_cased_rule(rule);
        let first = if backend.strip_cased_for_native {
            stripped.as_ref().unwrap_or(rule)
        } else {
            rule
        };
        if let Some(query) = native_query(sigma, target, first) {
            return Ok(query);
        }
        if !backend.strip_cased_for_native {
            if let Some(stripped) = stripped {
                if let Some(query) = native_query(sigma, target, &stripped) {
                    return Ok(query);
                }
            }
        }
    }
    Ok(fallback_query(backend, patterns))
}

/// [`generate_query_with_patterns`] where plain values are treated as
/// case-insensitive (the pre-`QueryPattern` behaviour).
pub fn generate_query_with(
    sigma: Option<&Path>,
    backend_id: &str,
    rule: &Value,
    patterns: &[String],
) -> Result<String, BackendBusy> {
    let patterns: Vec<QueryPattern> = patterns
        .iter()
        .map(|pattern| QueryPattern::new(pattern.clone(), false))
        .collect();
    generate_query_with_patterns(sigma, backend_id, rule, &patterns)
}

/// [`generate_query_with_patterns`] using `sigma` from PATH.
pub fn generate_query_patterns(
    backend_id: &str,
    rule: &Value,
    patterns: &[QueryPattern],
) -> Result<String, BackendBusy> {
    generate_query_with_patterns(find_sigma().as_deref(), backend_id, rule, patterns)
}

/// [`generate_query_with`] using `sigma` from PATH.
pub fn generate_query(
    backend_id: &str,
    rule: &Value,
    patterns: &[String],
) -> Result<String, BackendBusy> {
    generate_query_with(find_sigma().as_deref(), backend_id, rule, patterns)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn query_patterns(items: &[(&str, bool)]) -> Vec<QueryPattern> {
        items
            .iter()
            .map(|(value, case_sensitive)| QueryPattern::new(*value, *case_sensitive))
            .collect()
    }

    #[test]
    fn fallback_queries_escape_special_characters() {
        let rule = json!({"title": "t"});
        let q = generate_query_with(
            None,
            "splunk",
            &rule,
            &strings(&["cmd.exe", "evil\"quoted\\path", " "]),
        )
        .unwrap();
        assert_eq!(q, r#"_raw="*cmd.exe*" OR _raw="*evil\"quoted\\path*""#);
        assert_eq!(
            generate_query_with(None, "splunk", &rule, &[]).unwrap(),
            "_raw:*"
        );
        assert_eq!(
            generate_query_with(None, "kusto", &rule, &strings(&["a\"b"])).unwrap(),
            r#"DeviceProcessEvents | where ProcessCommandLine contains "a\"b""#
        );
        assert_eq!(
            generate_query_with(None, "qradar", &rule, &strings(&["50%_'x"])).unwrap(),
            r#"SELECT * FROM events WHERE "payload" ILIKE '%50\%\_''x%' ESCAPE '\\'"#
        );
        assert_eq!(
            generate_query_with(None, "elasticsearch", &rule, &strings(&["a+b:c/d"])).unwrap(),
            r"message:*a\+b\:c\/d*"
        );
        assert_eq!(
            generate_query_with(None, "crowdstrike", &rule, &strings(&["x"])).unwrap(),
            "CommandLine:*x*"
        );
        assert_eq!(
            generate_query_with(None, "nope", &rule, &[]).unwrap(),
            "# Unknown backend: nope"
        );
    }

    #[test]
    fn slot_count_from_env_value() {
        assert_eq!(slots_from(Some("3")), 3);
        assert_eq!(slots_from(Some("0")), 1);
        assert_eq!(slots_from(Some("-2")), 1);
        let cpus = thread::available_parallelism().map_or(1, |n| n.get());
        assert_eq!(slots_from(Some("junk")), cpus);
        assert_eq!(slots_from(Some("")), cpus);
        assert_eq!(slots_from(None), cpus);
    }

    #[cfg(unix)]
    #[test]
    fn installed_targets_reads_sigma_list_targets() {
        let dir = env::temp_dir().join(format!("yar2sig-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let listing = fake_sigma(
            &dir,
            "sigma-list",
            r#"if [ "$1" = list ] && [ "$2" = targets ]; then
  printf '+-------------+----------------------+------------------------------+\n'
  printf '| Identifier  | Target Query Language | Processing Pipeline Required |\n'
  printf '+-------------+----------------------+------------------------------+\n'
  printf '| q_radar_aql | QRadar backend       | Yes                          |\n'
  printf '| lucene      | Elasticsearch Lucene | Yes                          |\n'
  printf '| splunk      | Splunk SPL           | Yes                          |\n'
  printf '+-------------+----------------------+------------------------------+\n'
else
  exit 2
fi"#,
        );
        assert_eq!(
            installed_targets(&listing),
            Some(strings(&["q_radar_aql", "lucene", "splunk"]))
        );
        // A declared backend whose plugin is missing is not reported.
        assert!(!installed_targets(&listing)
            .unwrap()
            .contains(&"kusto".to_string()));
        let broken = fake_sigma(&dir, "sigma-broken", "exit 3");
        assert_eq!(installed_targets(&broken), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn case_sensitive_fallback_is_selective_per_backend() {
        let rule = json!({"title": "t"});
        let patterns = query_patterns(&[("PowerShell", true), ("hidden", false)]);

        // Kusto has `contains_cs`; QRadar AQL has `LIKE` (vs `ILIKE`).
        assert_eq!(
            generate_query_with_patterns(None, "kusto", &rule, &patterns).unwrap(),
            r#"DeviceProcessEvents | where ProcessCommandLine contains_cs "PowerShell" or ProcessCommandLine contains "hidden""#
        );
        assert_eq!(
            generate_query_with_patterns(None, "qradar", &rule, &patterns).unwrap(),
            r#"SELECT * FROM events WHERE "payload" LIKE '%PowerShell%' ESCAPE '\\' OR "payload" ILIKE '%hidden%' ESCAPE '\\'"#
        );
        // The other fallbacks have no case-sensitive substring operator, so
        // they stay case-insensitive instead of pretending otherwise.
        for backend in [
            "elasticsearch",
            "splunk",
            "carbonblack",
            "sentinelone",
            "crowdstrike",
        ] {
            let query = generate_query_with_patterns(None, backend, &rule, &patterns).unwrap();
            assert!(!query.contains("_cs"), "{backend}: {query}");
            assert!(!query.contains("LIKE"), "{backend}: {query}");
        }
        assert_eq!(
            generate_query_with_patterns(None, "splunk", &rule, &patterns).unwrap(),
            r#"_raw="*PowerShell*" OR _raw="*hidden*""#
        );
    }

    #[test]
    fn fallback_queries_escape_advanced_values() {
        let rule = json!({"title": "t"});
        // Whitespace must be escaped in a Lucene query string so a multi-word
        // value stays one search term.
        assert_eq!(
            generate_query_with_patterns(
                None,
                "elasticsearch",
                &rule,
                &query_patterns(&[("powershell -enc", true)]),
            )
            .unwrap(),
            r"message:*powershell\ \-enc*"
        );
        // Kusto literals escape quotes, backslashes and control characters.
        assert_eq!(
            generate_query_with_patterns(
                None,
                "kusto",
                &rule,
                &query_patterns(&[("a\"b\\c\n\t", true)]),
            )
            .unwrap(),
            r#"DeviceProcessEvents | where ProcessCommandLine contains_cs "a\"b\\c\n\t""#
        );
        // QRadar LIKE escapes its wildcards, escape char and quote; other
        // characters such as `[` are literal.
        assert_eq!(
            generate_query_with_patterns(
                None,
                "qradar",
                &rule,
                &query_patterns(&[("50%_'x[", true)]),
            )
            .unwrap(),
            r#"SELECT * FROM events WHERE "payload" LIKE '%50\%\_''x[%' ESCAPE '\\'"#
        );
        // Splunk quotes and backslashes are escaped; SPL search cannot escape
        // a literal `*`/`?`, which is documented as a fallback limitation.
        assert_eq!(
            generate_query_with_patterns(
                None,
                "splunk",
                &rule,
                &query_patterns(&[("a\"b\\c", true)]),
            )
            .unwrap(),
            r#"_raw="*a\"b\\c*""#
        );
    }

    #[test]
    fn strip_cased_removes_only_the_modifier_segment() {
        let rule = json!({
            "title": "t",
            "detection": {
                "sel1": {"CommandLine|wide|cased|contains": "Powershell"},
                "sel2": {"Image|cased": "cmd.exe", "CommandLine|contains": "x"},
                "condition": "sel1 and sel2"
            }
        });
        let stripped = strip_cased_rule(&rule).unwrap();
        assert_eq!(
            stripped["detection"]["sel1"],
            json!({"CommandLine|wide|contains": "Powershell"})
        );
        assert_eq!(
            stripped["detection"]["sel2"],
            json!({"Image": "cmd.exe", "CommandLine|contains": "x"})
        );
        assert_eq!(stripped["detection"]["condition"], "sel1 and sel2");
        // Nothing to strip -> None, so the caller can reuse the original.
        assert!(strip_cased_rule(&json!({
            "detection": {"sel1": {"CommandLine|contains": "x"}, "condition": "sel1"}
        }))
        .is_none());
    }

    #[cfg(unix)]
    fn fake_sigma(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[cfg(unix)]
    #[test]
    fn native_path_then_fallback_and_slot_release() {
        let dir = env::temp_dir().join(format!("yar2sig-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let rule = json!({"title": "t", "detection": {"sel": {"a": "b"}, "condition": "sel"}});

        let ok = fake_sigma(&dir, "sigma-ok", "echo native query");
        assert_eq!(
            generate_query_with(Some(&ok), "splunk", &rule, &strings(&["x"])).unwrap(),
            "native query"
        );
        // no native target: sigma is never run
        assert_eq!(
            generate_query_with(Some(&ok), "crowdstrike", &rule, &strings(&["x"])).unwrap(),
            "CommandLine:*x*"
        );

        let failing = fake_sigma(&dir, "sigma-fail", "exit 3");
        assert_eq!(
            generate_query_with(Some(&failing), "splunk", &rule, &strings(&["x"])).unwrap(),
            r#"_raw="*x*""#
        );
        let silent = fake_sigma(&dir, "sigma-silent", "exit 0");
        assert_eq!(
            generate_query_with(Some(&silent), "splunk", &rule, &strings(&["x"])).unwrap(),
            r#"_raw="*x*""#
        );

        // every slot busy -> BackendBusy, and the slots come back once the guards drop
        let guards: Vec<SlotGuard> = std::iter::from_fn(SlotGuard::try_acquire).collect();
        assert!(!guards.is_empty());
        assert_eq!(
            generate_query_with(Some(&ok), "splunk", &rule, &[]).unwrap_err(),
            BackendBusy
        );
        drop(guards);
        assert_eq!(
            generate_query_with(Some(&ok), "splunk", &rule, &[]).unwrap(),
            "native query"
        );
        assert!(SlotGuard::try_acquire().is_some());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn native_conversion_strips_cased_only_where_needed() {
        let dir = env::temp_dir().join(format!("yar2sig-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let rule = json!({
            "title": "t",
            "detection": {
                "sel": {"CommandLine|cased|contains": "PowerShell"},
                "condition": "sel"
            }
        });
        // This backend behaves like the pinned Lucene/Splunk/QRadar backends:
        // it rejects `|cased`, and reports it when it sees the modifier.
        let cased_aware = fake_sigma(
            &dir,
            "sigma-cased",
            r#"if [ "$1" = convert ]; then
  if [ "$(grep -c 'cased' "$5")" -gt 0 ]; then echo has-cased; exit 3; fi
  echo native-without-cased
fi"#,
        );
        let patterns = query_patterns(&[("PowerShell", true)]);
        assert_eq!(
            generate_query_with_patterns(Some(&cased_aware), "splunk", &rule, &patterns).unwrap(),
            "native-without-cased"
        );
        // Kusto is tried as emitted first; the retry removes `|cased` when the
        // installed target rejects it. The query still comes from sigma-cli.
        assert_eq!(
            generate_query_with_patterns(Some(&cased_aware), "kusto", &rule, &patterns).unwrap(),
            "native-without-cased"
        );
        // A backend that really supports `|cased` is used as emitted.
        let cased_supporting = fake_sigma(
            &dir,
            "sigma-supports-cased",
            r#"if [ "$1" = convert ]; then
  if [ "$(grep -c 'cased' "$5")" -gt 0 ]; then echo native-with-cased; exit 0; fi
  echo native-without-cased
fi"#,
        );
        assert_eq!(
            generate_query_with_patterns(Some(&cased_supporting), "kusto", &rule, &patterns)
                .unwrap(),
            "native-with-cased"
        );
        // When both attempts fail, the fallback query is used and keeps the
        // case-sensitive Kusto operator.
        let always_failing = fake_sigma(&dir, "sigma-fail", "exit 3");
        assert_eq!(
            generate_query_with_patterns(Some(&always_failing), "kusto", &rule, &patterns).unwrap(),
            r#"DeviceProcessEvents | where ProcessCommandLine contains_cs "PowerShell""#
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
