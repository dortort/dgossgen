use serde::Serialize;

/// How serious a lint finding is. `Error` marks a problem that prevents the
/// suite from being linted at all (e.g. invalid YAML); `Warning` marks a
/// likely-flake heuristic that the user may choose to accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LintIssue {
    pub file: String,
    /// 1-based line of the offending key in the source, when it could be
    /// located by a simple scan. `None` for findings not tied to one line
    /// (e.g. a whole-document YAML parse failure).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub severity: Severity,
    /// The diagnosis: what is wrong.
    pub message: String,
    /// The remediation: a concrete action that resolves the finding.
    pub suggestion: String,
}

/// Locate the 1-based line of a mapping key by a simple scan, so a lint finding
/// can point the user (and CI annotations) at the offending line. Matches a
/// line whose trimmed text begins with `key:`, tolerating single- or
/// double-quoted keys as goss/YAML may emit them. Returns the first match;
/// `None` if the key is not found literally (e.g. it only appears via a YAML
/// anchor), which the caller records as a line-less finding rather than
/// guessing.
fn find_key_line(content: &str, key: &str) -> Option<usize> {
    for (idx, raw) in content.lines().enumerate() {
        let trimmed = raw.trim_start();
        let rest = trimmed
            .strip_prefix(key)
            .or_else(|| trimmed.strip_prefix(&format!("\"{key}\"")))
            .or_else(|| trimmed.strip_prefix(&format!("'{key}'")));
        if let Some(after) = rest {
            if after.trim_start().starts_with(':') {
                return Some(idx + 1);
            }
        }
    }
    None
}

pub fn lint_goss_content(content: &str, filename: &str, issues: &mut Vec<LintIssue>) {
    // Check YAML validity
    let options = serde_saphyr::options! {
        // Goss suites routinely reuse one anchor many times, which the ratio heuristic rejects.
        budget: serde_saphyr::budget! { enforce_alias_anchor_ratio: false },
        non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::AsString,
    };
    let parsed: Result<serde_json::Value, _> =
        serde_saphyr::from_str_with_options(content, options);
    if parsed.is_err() {
        issues.push(LintIssue {
            file: filename.to_string(),
            line: None,
            severity: Severity::Error,
            message: "Invalid YAML syntax".to_string(),
            suggestion: "fix the YAML syntax error before linting (validate with `goss validate` or a YAML linter)".to_string(),
        });
        return;
    }

    let doc = parsed.expect("checked above");

    // Check for common flake patterns
    if let Some(mapping) = doc.as_object() {
        // Check for ephemeral paths
        if let Some(files) = mapping.get("file") {
            if let Some(file_map) = files.as_object() {
                for path in file_map.keys() {
                    if path.contains("/tmp/")
                        || path.contains("/var/cache/")
                        || path.contains("/proc/")
                    {
                        issues.push(LintIssue {
                            file: filename.to_string(),
                            line: find_key_line(content, path),
                            severity: Severity::Warning,
                            message: format!(
                                "File assertion on ephemeral path '{}' may be flaky",
                                path
                            ),
                            suggestion: "remove this assertion or move readiness-sensitive checks to goss_wait.yml".to_string(),
                        });
                    }
                }
            }
        }

        // Check for process assertions (often flaky)
        if let Some(processes) = mapping.get("process") {
            if let Some(proc_map) = processes.as_object() {
                if proc_map.len() > 3 {
                    issues.push(LintIssue {
                        file: filename.to_string(),
                        line: find_key_line(content, "process"),
                        severity: Severity::Warning,
                        message: "Many process assertions (>3) increase flake risk".to_string(),
                        suggestion: "keep only the primary process, or regenerate with `--profile minimal` to drop low-confidence process checks".to_string(),
                    });
                }
            }
        }

        // Check command timeouts
        if let Some(commands) = mapping.get("command") {
            if let Some(cmd_map) = commands.as_object() {
                for (key, val) in cmd_map {
                    if let Some(cmd_val) = val.as_object() {
                        let timeout = cmd_val.get("timeout").and_then(|v| v.as_u64());

                        if timeout.is_none() || timeout == Some(0) {
                            issues.push(LintIssue {
                                file: filename.to_string(),
                                line: find_key_line(content, key),
                                severity: Severity::Warning,
                                message: format!("Command '{}' has no timeout (may hang)", key),
                                suggestion: "add `timeout: 10000` (milliseconds) to this command"
                                    .to_string(),
                            });
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lint_invalid_yaml() {
        let mut issues = Vec::new();
        lint_goss_content("file: [", "goss.yml", &mut issues);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].message, "Invalid YAML syntax");
    }

    #[test]
    fn test_lint_ephemeral_path() {
        let yaml = "file:\n  /tmp/file:\n    exists: true\n";
        let mut issues = Vec::new();
        lint_goss_content(yaml, "goss.yml", &mut issues);
        assert!(issues.iter().any(|i| i.message.contains("ephemeral path")));
    }

    fn lint(yaml: &str) -> Vec<String> {
        let mut issues = Vec::new();
        lint_goss_content(yaml, "goss.yml", &mut issues);
        issues.into_iter().map(|i| i.message).collect()
    }

    #[test]
    fn test_lint_non_string_keys_are_checked_as_strings() {
        assert_eq!(
            lint("command:\n  123:\n    exec: x\n  true:\n    exec: y\n"),
            vec![
                "Command '123' has no timeout (may hang)",
                "Command 'true' has no timeout (may hang)",
            ]
        );
        assert!(lint("1: x\nfile:\n  42:\n    exists: true\n").is_empty());
    }

    #[test]
    fn test_lint_null_values_parse() {
        assert!(lint("command:\nfile:\n").is_empty());
        assert!(lint("command:\n  a:\n").is_empty());
        assert_eq!(
            lint("command:\n  a:\n    exec: x\n    timeout: ~\n"),
            vec!["Command 'a' has no timeout (may hang)"]
        );
        assert!(lint("").is_empty());
    }

    #[test]
    fn test_lint_null_or_complex_keys_are_invalid() {
        assert_eq!(
            lint("command:\n  ~:\n    exec: x\n"),
            vec!["Invalid YAML syntax"]
        );
        assert_eq!(
            lint("command:\n  ? [a, b]\n  : exec: x\n"),
            vec!["Invalid YAML syntax"]
        );
    }

    #[test]
    fn test_lint_resolves_anchors_aliases_and_merge_keys() {
        let yaml = "command:\n  a: &d\n    exec: x\n    timeout: 1000\n  b: *d\n  c:\n    <<: *d\n    exec: y\n";
        assert!(lint(yaml).is_empty());
    }

    #[test]
    fn test_lint_accepts_many_aliases_of_one_anchor() {
        let mut yaml = String::from("defaults: &d {timeout: 1000}\ncommand:\n");
        for i in 0..300 {
            yaml.push_str(&format!("  c{i}:\n    <<: *d\n    exec: x\n"));
        }
        assert!(lint(&yaml).is_empty());
    }

    #[test]
    fn test_lint_accepts_non_finite_floats() {
        assert!(lint("command:\n  a:\n    exec: .nan\n    timeout: .inf\n")
            .iter()
            .all(|m| m != "Invalid YAML syntax"));
    }

    #[test]
    fn test_lint_reports_in_document_order() {
        assert_eq!(
            lint("command:\n  zeta:\n    exec: x\n  alpha:\n    exec: y\n"),
            vec![
                "Command 'zeta' has no timeout (may hang)",
                "Command 'alpha' has no timeout (may hang)",
            ]
        );
    }

    #[test]
    fn test_lint_duplicate_key_is_invalid() {
        assert_eq!(
            lint("command:\n  a:\n    exec: x\n  a:\n    exec: y\n"),
            vec!["Invalid YAML syntax"]
        );
    }

    #[test]
    fn test_lint_many_processes_flagged_over_three() {
        // More than three process assertions raises the flake-risk finding.
        let yaml = "process:\n  a: {}\n  b: {}\n  c: {}\n  d: {}\n";
        assert_eq!(
            lint(yaml),
            vec!["Many process assertions (>3) increase flake risk"]
        );
    }

    #[test]
    fn test_lint_three_processes_not_flagged() {
        // Exactly three is the boundary: at or below the threshold, no finding.
        let yaml = "process:\n  a: {}\n  b: {}\n  c: {}\n";
        assert!(lint(yaml).is_empty());
    }

    fn issues_for(yaml: &str) -> Vec<LintIssue> {
        let mut issues = Vec::new();
        lint_goss_content(yaml, "goss.yml", &mut issues);
        issues
    }

    #[test]
    fn test_timeout_issue_carries_remediation_and_line() {
        let yaml = "command:\n  a:\n    exec: x\n";
        let issues = issues_for(yaml);
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.severity, Severity::Warning);
        assert_eq!(issue.file, "goss.yml");
        // The remediation names the concrete fix.
        assert!(
            issue.suggestion.contains("timeout: 10000"),
            "suggestion was: {}",
            issue.suggestion
        );
        // The command key 'a' is on line 2 (1-based).
        assert_eq!(issue.line, Some(2));
    }

    #[test]
    fn test_ephemeral_path_issue_carries_remediation_and_line() {
        let yaml = "file:\n  /tmp/cache:\n    exists: true\n";
        let issues = issues_for(yaml);
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.severity, Severity::Warning);
        assert!(
            issue.suggestion.contains("goss_wait.yml"),
            "suggestion was: {}",
            issue.suggestion
        );
        assert_eq!(issue.line, Some(2));
    }

    #[test]
    fn test_process_count_issue_carries_remediation_and_line() {
        let yaml = "process:\n  a: {}\n  b: {}\n  c: {}\n  d: {}\n";
        let issues = issues_for(yaml);
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.severity, Severity::Warning);
        assert!(
            issue.suggestion.contains("--profile minimal"),
            "suggestion was: {}",
            issue.suggestion
        );
        // Points at the top-level `process:` key on line 1.
        assert_eq!(issue.line, Some(1));
    }

    #[test]
    fn test_invalid_yaml_is_error_severity_with_no_line() {
        let issues = issues_for("file: [");
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].severity, Severity::Error);
        assert_eq!(issues[0].line, None);
        assert!(!issues[0].suggestion.is_empty());
    }

    #[test]
    fn test_find_key_line_matches_quoted_keys_and_misses_absent() {
        let content = "command:\n  \"quoted\":\n    exec: x\n  'single':\n    exec: y\n";
        assert_eq!(find_key_line(content, "command"), Some(1));
        assert_eq!(find_key_line(content, "quoted"), Some(2));
        assert_eq!(find_key_line(content, "single"), Some(4));
        // A key that never appears literally yields no line rather than a guess.
        assert_eq!(find_key_line(content, "absent"), None);
        // A prefix of a real key must not match (`comm` is not `command`).
        assert_eq!(find_key_line(content, "comm"), None);
    }

    #[test]
    fn test_issue_serializes_to_expected_json_shape() {
        let yaml = "command:\n  a:\n    exec: x\n";
        let issues = issues_for(yaml);
        let value = serde_json::to_value(&issues[0]).unwrap();
        assert_eq!(value["file"], "goss.yml");
        assert_eq!(value["severity"], "warning");
        assert_eq!(value["line"], 2);
        assert!(value["message"].is_string());
        assert!(value["suggestion"].is_string());
    }

    #[test]
    fn test_lineless_issue_omits_line_in_json() {
        let issues = issues_for("file: [");
        let value = serde_json::to_value(&issues[0]).unwrap();
        // `line: None` is skipped, not serialized as null.
        assert!(value.get("line").is_none());
        assert_eq!(value["severity"], "error");
    }
}
