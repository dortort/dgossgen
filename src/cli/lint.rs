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

/// True if `trimmed` (a line with leading whitespace already removed) opens the
/// mapping key `key`, i.e. it is `key:`, tolerating single- or double-quoted
/// keys as goss/YAML may emit them. The character after the key name must be a
/// YAML mapping-value indicator — a colon that ends the line or is followed by
/// whitespace — so `comm` does not match `command:`, `exec` does not match a
/// sibling `execute:`, and (crucially) a colon that is part of a longer plain
/// key does not match a prefix of it: `check` must not match `check:verbose:`.
fn line_opens_key(trimmed: &str, key: &str) -> bool {
    let rest = trimmed
        .strip_prefix(key)
        .or_else(|| trimmed.strip_prefix(&format!("\"{key}\"")))
        .or_else(|| trimmed.strip_prefix(&format!("'{key}'")));
    match rest.and_then(|after| after.strip_prefix(':')) {
        // `key:` at end of line, or `key: value` / `key:\tvalue`.
        Some(after_colon) => after_colon.is_empty() || after_colon.starts_with([' ', '\t']),
        None => false,
    }
}

/// Leading-space count of `raw` (YAML indentation is spaces, never tabs).
fn indent_of(raw: &str) -> usize {
    raw.len() - raw.trim_start().len()
}

/// Net change in flow-collection nesting contributed by `line`: `+1` per `{`
/// or `[`, `-1` per `}` or `]`. Used to tell when the scan is inside a
/// flow-style mapping/sequence, where keys do not sit on their own block lines
/// and indentation no longer identifies a node. Braces inside single- or
/// double-quoted scalars are ignored (a double-quoted `\"` escape is honored),
/// and a `#` comment (at line start or after whitespace, outside quotes) ends
/// the count, so neither a quoted shell string in an `exec:` value (e.g. `awk
/// '{print}'`) nor a trailing `# note }` comment perturbs it. This is still a
/// heuristic, not a YAML tokenizer: multi-line quoted and block scalars can
/// mislead it, but on realistic (block-style, machine-generated) goss suites
/// the locator matches a block key directly or declines; it uses depth only to
/// skip the interior of a flow collection.
fn flow_delta(line: &str) -> i32 {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    // Start-of-line counts as "preceded by whitespace" for the comment rule.
    let mut prev_ws = true;
    for c in line.chars() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if q == '"' && c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            prev_ws = false;
            continue;
        }
        match c {
            // A `#` after whitespace (or at line start) begins a comment that
            // runs to end of line and contributes no nesting.
            '#' if prev_ws => break,
            '"' | '\'' => {
                quote = Some(c);
                prev_ws = false;
            }
            '{' | '[' => {
                depth += 1;
                prev_ws = false;
            }
            '}' | ']' => {
                depth -= 1;
                prev_ws = false;
            }
            _ => prev_ws = c.is_whitespace(),
        }
    }
    depth
}

/// Locate the 1-based line of a top-level mapping key (indentation zero), so a
/// section-level finding such as the process-count rule can point at the
/// section header. `None` if the key never appears literally at top level.
fn find_top_level_key_line(content: &str, key: &str) -> Option<usize> {
    content.lines().enumerate().find_map(|(idx, raw)| {
        let trimmed = raw.trim_start();
        (indent_of(raw) == 0 && line_opens_key(trimmed, key)).then_some(idx + 1)
    })
}

/// Locate the 1-based line of `key` *within* the top-level `section` block, so
/// a finding points at the offending assertion rather than a same-named key in
/// another section (e.g. `command.nginx` vs `process.nginx`). Only keys at the
/// first indentation level under the section header match, so a child key such
/// as `exec:` cannot be mistaken for a resource key. Returns the first match
/// inside the section; `None` if the section or key is absent, the key is
/// present only via a YAML anchor (so it has no literal line), or the section
/// is written in flow style (`command: {a: {...}, ...}`) where indentation no
/// longer identifies a node — in every such case the caller records a
/// line-less finding rather than guessing a wrong line.
fn find_key_line_in_section(content: &str, section: &str, key: &str) -> Option<usize> {
    let mut in_section = false;
    let mut key_indent: Option<usize> = None;
    // Running flow-collection depth. A line is structural (a block-mapping key
    // or section header) only when the scan is at depth 0 at its start; lines
    // inside a flow collection are its interior, not block keys.
    let mut flow_depth: i32 = 0;
    for (idx, raw) in content.lines().enumerate() {
        let depth_at_line_start = flow_depth;
        flow_depth = (flow_depth + flow_delta(raw)).max(0);

        let trimmed = raw.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Inside a flow collection: indentation is meaningless here, so do not
        // treat this line as a section header or key.
        if depth_at_line_start > 0 {
            continue;
        }
        let indent = indent_of(raw);
        if indent == 0 {
            // A new top-level key starts (or restarts) section tracking.
            in_section = line_opens_key(trimmed, section);
            key_indent = None;
            continue;
        }
        if !in_section {
            continue;
        }
        // The first indented line fixes the depth of resource keys; match only
        // at that depth so nested spec fields are never mistaken for keys.
        let depth = *key_indent.get_or_insert(indent);
        if indent == depth && line_opens_key(trimmed, key) {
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
                            line: find_key_line_in_section(content, "file", path),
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
                        line: find_top_level_key_line(content, "process"),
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
                                line: find_key_line_in_section(content, "command", key),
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
    fn test_section_lookup_matches_quoted_keys_and_misses_absent() {
        let content = "command:\n  \"quoted\":\n    exec: x\n  'single':\n    exec: y\n";
        assert_eq!(find_top_level_key_line(content, "command"), Some(1));
        assert_eq!(
            find_key_line_in_section(content, "command", "quoted"),
            Some(2)
        );
        assert_eq!(
            find_key_line_in_section(content, "command", "single"),
            Some(4)
        );
        // A key that never appears literally yields no line rather than a guess.
        assert_eq!(find_key_line_in_section(content, "command", "absent"), None);
        // A prefix of a real key must not match (`comm` is not `command`).
        assert_eq!(find_top_level_key_line(content, "comm"), None);
        // A child spec field at a deeper indent is not a resource key.
        assert_eq!(find_key_line_in_section(content, "command", "exec"), None);
    }

    #[test]
    fn test_line_opens_key_requires_mapping_delimiter_not_plain_key_colon() {
        // A colon inside a longer plain key is not a mapping delimiter: `check`
        // must not open on `check:verbose:`.
        assert!(line_opens_key("check:", "check"));
        assert!(line_opens_key("check: {exec: echo}", "check"));
        assert!(!line_opens_key("check:verbose:", "check"));
        assert!(!line_opens_key("check:verbose: {}", "check"));
        // The full colon-bearing key still matches itself.
        assert!(line_opens_key("check:verbose:", "check:verbose"));
        // Tab after the colon is also a delimiter.
        assert!(line_opens_key("a:\tx", "a"));
    }

    #[test]
    fn test_section_lookup_skips_same_prefixed_plain_key() {
        // Regression (codex/coderabbit P2): a sibling whose name begins with the
        // target name plus a colon must not steal the location.
        let content = "command:\n  check:verbose:\n    exec: echo\n    timeout: 10000\n  check:\n    exec: echo\n";
        assert_eq!(
            find_key_line_in_section(content, "command", "check"),
            Some(5)
        );
    }

    #[test]
    fn test_timeout_finding_skips_colon_bearing_sibling() {
        // End-to-end: the finding for `check` (no timeout, line 5) is not
        // mislocated to the timeout-bearing `check:verbose` entry (line 2).
        let yaml = "command:\n  check:verbose:\n    exec: echo\n    timeout: 10000\n  check:\n    exec: echo\n";
        let issues = issues_for(yaml);
        let timeout = issues
            .iter()
            .find(|i| i.message.contains("Command 'check' has no timeout"))
            .expect("command 'check' lacks a timeout");
        assert_eq!(timeout.line, Some(5));
    }

    #[test]
    fn test_flow_delta_ignores_braces_in_quoted_scalars() {
        // Balanced structural braces: net zero.
        assert_eq!(flow_delta("a: {b: c}"), 0);
        // Braces inside quotes do not count.
        assert_eq!(flow_delta("exec: \"echo {{{\""), 0);
        assert_eq!(flow_delta("exec: 'awk {print}'"), 0);
        // A real structural open with a quoted brace in the value.
        assert_eq!(flow_delta("holder: {note: \"}}\"},"), 0);
        // Escaped quote inside a double-quoted scalar keeps us in the string.
        assert_eq!(flow_delta("v: \"a\\\"{\""), 0);
        // Braces inside a comment do not count.
        assert_eq!(flow_delta("holder: { # }}"), 1);
        assert_eq!(flow_delta("# }}}}"), 0);
        // A '#' not preceded by whitespace is not a comment.
        assert_eq!(flow_delta("url: a#b{"), 1);
    }

    #[test]
    fn test_section_lookup_ignores_braces_in_comments() {
        // Regression (coderabbit): braces inside a comment must not close a flow
        // collection early and mislocate a finding onto an interior node.
        let content = "command: {\n  holder: { # }}\n  exec: echo,\n  timeout: 1000},\n  exec: {exec: echo}\n}\n";
        // The whole section is a flow mapping, so the locator declines rather
        // than pointing at the interior `exec` on line 3.
        assert_eq!(find_key_line_in_section(content, "command", "exec"), None);
    }

    #[test]
    fn test_section_lookup_unbalanced_quoted_brace_in_exec_does_not_hide_sibling() {
        // A block command whose exec value carries an unbalanced brace *inside a
        // quoted string* must not be mistaken for opening a flow collection, so
        // a later sibling without a timeout is still located.
        let content =
            "command:\n  a:\n    exec: \"echo {\"\n    timeout: 1000\n  b:\n    exec: x\n";
        assert_eq!(find_key_line_in_section(content, "command", "b"), Some(5));
    }

    #[test]
    fn test_section_lookup_locates_block_key_with_inline_flow_value() {
        // A block-mapping key whose value is a single-line flow mapping (braces
        // open and close on the same line) still locates normally.
        let content = "command:\n  a: {exec: echo, timeout: 1000}\n  b: {exec: x}\n";
        assert_eq!(find_key_line_in_section(content, "command", "b"), Some(3));
    }

    #[test]
    fn test_section_lookup_declines_inside_multiline_flow_mapping() {
        // Regression (coderabbit): in a multi-line flow mapping, interior lines
        // share indentation with real keys, so the locator must decline (None)
        // rather than point at a node inside the flow value.
        let content =
            "command: {\n  holder: {\n  exec: echo,\n  timeout: 1000},\n  check: {exec: echo}\n}\n";
        assert_eq!(find_key_line_in_section(content, "command", "exec"), None);
        assert_eq!(find_key_line_in_section(content, "command", "check"), None);
    }

    #[test]
    fn test_section_lookup_resumes_after_flow_value_closes() {
        // After a multi-line flow value closes, block-key matching resumes.
        let content =
            "command:\n  holder: {exec: echo,\n    timeout: 1000}\n  check:\n    exec: x\n";
        assert_eq!(
            find_key_line_in_section(content, "command", "check"),
            Some(4)
        );
    }

    #[test]
    fn test_section_lookup_scopes_same_named_keys_to_their_section() {
        // Regression (codex P2): the same key name in two sections must resolve
        // to the key in the requested section, not the first in the document.
        let content = "process:\n  nginx: {}\ncommand:\n  nginx:\n    exec: nginx -v\n";
        assert_eq!(
            find_key_line_in_section(content, "command", "nginx"),
            Some(4)
        );
        assert_eq!(find_key_line_in_section(content, "file", "nginx"), None);
        assert_eq!(find_top_level_key_line(content, "process"), Some(1));
    }

    #[test]
    fn test_timeout_finding_points_at_command_not_same_named_process() {
        // End-to-end through the rule: a command sharing a name with a process
        // assertion reports the command's line (4), not the process's (2).
        let yaml = "process:\n  nginx: {}\ncommand:\n  nginx:\n    exec: nginx -v\n";
        let issues = issues_for(yaml);
        let timeout = issues
            .iter()
            .find(|i| i.message.contains("has no timeout"))
            .expect("command 'nginx' lacks a timeout");
        assert_eq!(timeout.line, Some(4));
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
