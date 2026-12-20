/// How serious a lint finding is. `Error` marks a file that could not be
/// parsed at all; `Warning` marks a valid file that carries a likely-flaky
/// assertion. Serialized lowercase so JSON consumers (and CI annotators) get
/// stable `"error"`/`"warning"` strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

/// A single lint finding.
///
/// `message` states the diagnosis and `suggestion` the remediation, kept in
/// separate fields so machine consumers can present them independently and so
/// the diagnosis text stays stable regardless of wording changes to the fix.
/// `line` is a best-effort 1-based source line for the offending key (a plain
/// scan of the input), `None` when it cannot be localized (e.g. a whole-file
/// parse failure).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LintIssue {
    pub file: String,
    pub line: Option<usize>,
    pub severity: Severity,
    pub message: String,
    pub suggestion: Option<String>,
}

/// Best-effort 1-based line of the mapping key `key` in `content`.
///
/// Goss suites are plain block-style YAML, so a key appears as the first token
/// on its line followed by `:`. We scan for the first line whose pre-colon
/// token (with any surrounding quotes stripped) equals `key`. This is a
/// heuristic locator for CI annotations, not a YAML parser, so it deliberately
/// ignores flow-style and anchors; callers treat a miss (`None`) as "unknown".
fn find_key_line(content: &str, key: &str) -> Option<usize> {
    content.lines().enumerate().find_map(|(idx, raw)| {
        let line = raw.trim();
        let before_colon = line.split_once(':').map(|(head, _)| head)?;
        let token = before_colon.trim().trim_matches(|c| c == '"' || c == '\'');
        (token == key).then_some(idx + 1)
    })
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
            suggestion: Some("fix the YAML syntax so the file parses".to_string()),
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
                            suggestion: Some(
                                "remove this assertion, or move readiness-sensitive checks to goss_wait.yml"
                                    .to_string(),
                            ),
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
                        suggestion: Some(
                            "keep only the primary process, or regenerate with --profile minimal to drop low-confidence process checks"
                                .to_string(),
                        ),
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
                                suggestion: Some("add 'timeout: 10000'".to_string()),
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

    fn one_issue(yaml: &str) -> LintIssue {
        let mut issues = Vec::new();
        lint_goss_content(yaml, "goss.yml", &mut issues);
        assert_eq!(issues.len(), 1, "expected exactly one issue for: {yaml}");
        issues.into_iter().next().unwrap()
    }

    #[test]
    fn test_ephemeral_path_carries_remediation_and_location() {
        let issue = one_issue("file:\n  /tmp/cache:\n    exists: true\n");
        assert_eq!(issue.severity, Severity::Warning);
        assert_eq!(issue.line, Some(2));
        let suggestion = issue.suggestion.expect("ephemeral path has a suggestion");
        assert!(
            suggestion.contains("goss_wait.yml"),
            "suggestion should point at the readiness file: {suggestion}"
        );
    }

    #[test]
    fn test_process_count_carries_remediation_and_location() {
        let issue = one_issue("process:\n  a: {}\n  b: {}\n  c: {}\n  d: {}\n");
        assert_eq!(issue.severity, Severity::Warning);
        // The finding is attributed to the `process:` block header.
        assert_eq!(issue.line, Some(1));
        let suggestion = issue.suggestion.expect("process count has a suggestion");
        assert!(
            suggestion.contains("--profile minimal"),
            "suggestion should name the minimal profile: {suggestion}"
        );
    }

    #[test]
    fn test_missing_timeout_carries_remediation_and_location() {
        let issue = one_issue("command:\n  probe:\n    exec: x\n");
        assert_eq!(issue.severity, Severity::Warning);
        assert_eq!(issue.line, Some(2));
        let suggestion = issue.suggestion.expect("missing timeout has a suggestion");
        assert!(
            suggestion.contains("timeout: 10000"),
            "suggestion should give the concrete timeout line: {suggestion}"
        );
    }

    #[test]
    fn test_invalid_yaml_is_error_severity_without_line() {
        let issue = one_issue("file: [");
        assert_eq!(issue.message, "Invalid YAML syntax");
        assert_eq!(issue.severity, Severity::Error);
        assert_eq!(issue.line, None);
        assert!(issue.suggestion.is_some());
    }

    #[test]
    fn test_find_key_line_handles_quoted_and_missing_keys() {
        let yaml = "command:\n  'quoted name':\n    exec: x\n";
        assert_eq!(find_key_line(yaml, "quoted name"), Some(2));
        assert_eq!(find_key_line(yaml, "absent"), None);
        // A path that only appears inside a value must not be mislocated to it.
        let yaml = "file:\n  /app/log:\n    contains: /tmp/other\n";
        assert_eq!(find_key_line(yaml, "/app/log"), Some(2));
        assert_eq!(find_key_line(yaml, "/tmp/other"), None);
    }
}
