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

/// Leading-space indentation (in columns) of `raw`.
fn indent_of(raw: &str) -> usize {
    raw.len() - raw.trim_start().len()
}

/// The pre-colon key token of a block-mapping line, quotes stripped — or
/// `None` when the line is blank, a comment, or has no `:` (so is not a
/// `key:` line). Only the text *before* the first colon is considered, so a
/// scalar value such as `/tmp/x` in `contains: /tmp/x` is never mistaken for a
/// key.
fn key_token(raw: &str) -> Option<&str> {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let head = line.split_once(':')?.0;
    Some(head.trim().trim_matches(|c| c == '"' || c == '\''))
}

/// Best-effort 1-based line of the top-level `section:` key (e.g. `process:`).
///
/// A heuristic locator for CI annotations, not a YAML parser: it matches the
/// first column-0 `key:` line whose token equals `section`, and callers treat
/// a miss (`None`) as "unknown".
fn section_line(content: &str, section: &str) -> Option<usize> {
    content.lines().enumerate().find_map(|(idx, raw)| {
        (indent_of(raw) == 0 && key_token(raw) == Some(section)).then_some(idx + 1)
    })
}

/// Best-effort 1-based line of `key` as a *direct member* of the top-level
/// `section` block (e.g. a command name under `command:`).
///
/// The scan is scoped to the section's own block and to that block's child
/// indent, so neither a nested value line (`timeout: 0`) nor a same-named key
/// living in a different section is mistaken for the member. It is a heuristic
/// for CI annotations, not a YAML parser — callers treat a miss (`None`) as
/// "unknown" rather than guessing.
fn member_line(content: &str, section: &str, key: &str) -> Option<usize> {
    let mut in_section = false;
    let mut child_indent: Option<usize> = None;

    for (idx, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let indent = indent_of(raw);

        if !in_section {
            if indent == 0 && key_token(raw) == Some(section) {
                in_section = true;
            }
            continue;
        }

        if indent == 0 {
            // A new top-level key ends the section; re-enter only if it is
            // another occurrence of the same section (duplicate keys are
            // rejected upstream, but stay robust).
            in_section = key_token(raw) == Some(section);
            child_indent = None;
            continue;
        }

        // Inside the section body: lock onto the first child indent seen and
        // only match keys at exactly that depth.
        let depth = *child_indent.get_or_insert(indent);
        if indent == depth && key_token(raw) == Some(key) {
            return Some(idx + 1);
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
                            line: member_line(content, "file", path),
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
                        line: section_line(content, "process"),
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
                                line: member_line(content, "command", key),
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
    fn test_member_line_handles_quoted_and_missing_keys() {
        let yaml = "command:\n  'quoted name':\n    exec: x\n";
        assert_eq!(member_line(yaml, "command", "quoted name"), Some(2));
        assert_eq!(member_line(yaml, "command", "absent"), None);
        // A scalar that only appears in a value must not be mislocated to it.
        let yaml = "file:\n  /app/log:\n    contains: /tmp/other\n";
        assert_eq!(member_line(yaml, "file", "/app/log"), Some(2));
        assert_eq!(member_line(yaml, "file", "/tmp/other"), None);
    }

    #[test]
    fn test_member_line_ignores_nested_value_line_with_same_name() {
        // A command literally named `timeout` must resolve to its own key line
        // (5), not to the `timeout: 0` value nested under an earlier command.
        let yaml = "command:\n  alpha:\n    exec: x\n    timeout: 0\n  timeout:\n    exec: y\n";
        assert_eq!(member_line(yaml, "command", "timeout"), Some(5));
    }

    #[test]
    fn test_member_line_is_scoped_to_its_section() {
        // The same key name in two sections resolves within the requested
        // section only — not to the first textual occurrence.
        let yaml =
            "command:\n  /tmp/cache:\n    exec: ls\n    timeout: 5000\nfile:\n  /tmp/cache:\n    exists: true\n";
        assert_eq!(member_line(yaml, "file", "/tmp/cache"), Some(6));
        assert_eq!(member_line(yaml, "command", "/tmp/cache"), Some(2));
    }

    #[test]
    fn test_ephemeral_path_located_in_file_section_despite_command_collision() {
        // End-to-end: the ephemeral-path finding is for the file-section key and
        // must report its real line (6), not the colliding command key (2),
        // which carries a timeout and so raises no finding of its own.
        let yaml =
            "command:\n  /tmp/cache:\n    exec: ls\n    timeout: 5000\nfile:\n  /tmp/cache:\n    exists: true\n";
        let issue = one_issue(yaml);
        assert!(issue.message.contains("ephemeral path"));
        assert_eq!(issue.line, Some(6));
    }

    #[test]
    fn test_section_line_locates_top_level_header() {
        let yaml = "file:\n  /x:\n    exists: true\nprocess:\n  a: {}\n";
        assert_eq!(section_line(yaml, "process"), Some(4));
        assert_eq!(section_line(yaml, "absent"), None);
        // A `process` key nested inside another block is not the top-level one.
        let yaml = "command:\n  process:\n    exec: x\n";
        assert_eq!(section_line(yaml, "process"), None);
    }
}
