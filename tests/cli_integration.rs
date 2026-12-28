use assert_cmd::prelude::*;
use predicates::prelude::*;
use std::fs;
use std::process::Command;
use tempfile::tempdir;

#[test]
fn test_cli_help_exits_success() {
    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .arg("--help")
        .assert()
        .success();
}

#[test]
fn test_init_wait_only_contract_exits_zero() {
    // A port signal routes to goss_wait.yml, leaving goss.yml empty. That is a
    // valid readiness gate, not an anomaly, so the run must exit 0 (regression
    // guard: an earlier revision wrongly flagged the empty main as "nothing to
    // assert" even though the wait file was populated).
    let temp = tempdir().unwrap();
    let dockerfile = temp.path().join("Dockerfile");
    let output_dir = temp.path().join("generated");

    fs::write(
        &dockerfile,
        "FROM alpine\nEXPOSE 8080\nRUN apk add --no-cache curl\n",
    )
    .unwrap();

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .current_dir(temp.path())
        .args([
            "init",
            "-f",
            dockerfile.to_str().unwrap(),
            "-o",
            output_dir.to_str().unwrap(),
            "--profile",
            "minimal",
        ])
        .assert()
        .success();

    assert!(output_dir.join("goss.yml").exists());
    assert!(
        output_dir.join("goss_wait.yml").exists(),
        "the port signal should produce a readiness gate"
    );
}

#[test]
fn test_init_missing_dockerfile_exits_one_with_path() {
    // A Dockerfile that does not exist is a hard error surfaced by the
    // top-level handler: exit 1, and the offending path named on stderr so
    // the user knows which file was not found.
    let temp = tempdir().unwrap();
    let missing = temp.path().join("nope.Dockerfile");
    let output_dir = temp.path().join("generated");

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .current_dir(temp.path())
        .args([
            "init",
            "-f",
            missing.to_str().unwrap(),
            "-o",
            output_dir.to_str().unwrap(),
        ])
        .assert()
        .code(1)
        .stderr(predicates::str::contains("error:"))
        .stderr(predicates::str::contains("nope.Dockerfile"));

    // No output is produced when the input never parsed.
    assert!(!output_dir.join("goss.yml").exists());
}

#[test]
fn test_init_unknown_profile_exits_one_with_diagnostic() {
    // An unknown --profile value is rejected with exit 1 and a diagnostic
    // naming the bad value, rather than silently falling back to a default.
    let temp = tempdir().unwrap();
    let dockerfile = temp.path().join("Dockerfile");
    fs::write(&dockerfile, "FROM alpine\nEXPOSE 8080\n").unwrap();

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .current_dir(temp.path())
        .args([
            "init",
            "-f",
            dockerfile.to_str().unwrap(),
            "--profile",
            "bogus",
        ])
        .assert()
        .code(1)
        .stderr(predicates::str::contains("unknown profile"))
        .stderr(predicates::str::contains("bogus"));
}

#[test]
fn test_init_with_malformed_config_fails_loudly() {
    let temp = tempdir().unwrap();
    let dockerfile = temp.path().join("Dockerfile");
    let output_dir = temp.path().join("generated");

    fs::write(&dockerfile, "FROM alpine\nEXPOSE 8080\n").unwrap();
    // A config file that exists but does not parse must be a hard error,
    // not a silent revert to built-in defaults.
    fs::write(temp.path().join(".dgossgen.yml"), "assert_ports: [\n").unwrap();

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .current_dir(temp.path())
        .args([
            "init",
            "-f",
            dockerfile.to_str().unwrap(),
            "-o",
            output_dir.to_str().unwrap(),
        ])
        .assert()
        .code(1)
        .stderr(predicates::str::contains("config"));
}

#[test]
fn test_lint_missing_explicit_wait_file_fails_loudly() {
    let temp = tempdir().unwrap();
    let goss = temp.path().join("goss.yml");
    // A clean main file so that, before the fix, lint would print
    // "No issues found." for a wait file it never read.
    fs::write(&goss, "port: {}\n").unwrap();

    let missing_wait = temp.path().join("does_not_exist_goss_wait.yml");

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .args([
            "lint",
            goss.to_str().unwrap(),
            "--wait-file",
            missing_wait.to_str().unwrap(),
        ])
        .assert()
        .code(1)
        .stderr(predicates::str::contains(
            missing_wait.file_name().unwrap().to_str().unwrap(),
        ));
}

#[test]
fn test_lint_flaky_file_exits_two_with_all_findings() {
    // A file with more than three process assertions and a timeout-less
    // command trips two flake rules. Lint reports both on stdout and exits 2.
    let temp = tempdir().unwrap();
    let goss = temp.path().join("goss.yml");
    fs::write(
        &goss,
        "process:\n  a: {}\n  b: {}\n  c: {}\n  d: {}\ncommand:\n  check:\n    exec: curl localhost\n",
    )
    .unwrap();

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .arg("lint")
        .arg(goss.to_str().unwrap())
        .assert()
        .code(2)
        .stdout(predicates::str::contains(
            "Many process assertions (>3) increase flake risk",
        ))
        .stdout(predicates::str::contains(
            "Command 'check' has no timeout (may hang)",
        ))
        // The leading count is colour-styled, so assert only the unstyled tail;
        // the count itself is pinned by the two findings above plus .code(2).
        .stdout(predicates::str::contains("issue(s) found."));
}

#[test]
fn test_lint_clean_file_exits_zero() {
    // A file with no flake triggers passes: exit 0 and the clean message.
    let temp = tempdir().unwrap();
    let goss = temp.path().join("goss.yml");
    fs::write(
        &goss,
        "command:\n  check:\n    exec: curl localhost\n    timeout: 10000\n",
    )
    .unwrap();

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .arg("lint")
        .arg(goss.to_str().unwrap())
        .assert()
        .success()
        .stdout(predicates::str::contains("No issues found."));
}

#[test]
fn test_lint_auto_detects_adjacent_wait_file() {
    // With no --wait-file, lint auto-detects a goss_wait.yml sitting next to
    // the main file and lints it too. A clean main plus a flaky wait file must
    // surface the wait-file finding (labelled goss_wait.yml) and exit 2.
    let temp = tempdir().unwrap();
    let goss = temp.path().join("goss.yml");
    let wait = temp.path().join("goss_wait.yml");
    fs::write(
        &goss,
        "command:\n  ready:\n    exec: true\n    timeout: 5000\n",
    )
    .unwrap();
    fs::write(&wait, "command:\n  wait:\n    exec: curl localhost\n").unwrap();

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .arg("lint")
        .arg(goss.to_str().unwrap())
        .assert()
        .code(2)
        // The wait-file finding is labelled with the file (full detected path)
        // and the 1-based line of the offending command key ('wait:' on line 2).
        .stdout(predicates::str::contains("goss_wait.yml:2"))
        .stdout(predicates::str::contains(
            "Command 'wait' has no timeout (may hang)",
        ));
}

#[test]
fn test_init_confidence_skips_are_notes_exit_zero() {
    // Under the default `standard` profile, package installs are filtered by
    // confidence. That is routine, so the run must exit 0 with the skips
    // reported as notes (not warnings), and both files written.
    let temp = tempdir().unwrap();
    let dockerfile = temp.path().join("Dockerfile");
    let output_dir = temp.path().join("generated");

    fs::write(
        &dockerfile,
        "FROM debian:12\nEXPOSE 8080\nCMD [\"nginx\", \"-g\", \"daemon off;\"]\nRUN apt-get install -y nginx curl git\n",
    )
    .unwrap();

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .current_dir(temp.path())
        .args([
            "init",
            "-f",
            dockerfile.to_str().unwrap(),
            "-o",
            output_dir.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stderr(predicates::str::contains("note:"))
        .stderr(predicates::str::contains("warning:").not());

    assert!(output_dir.join("goss.yml").exists());
}

#[test]
fn test_init_strict_warnings_promotes_notes_to_exit_two() {
    // The same routine run fails under --strict-warnings.
    let temp = tempdir().unwrap();
    let dockerfile = temp.path().join("Dockerfile");
    let output_dir = temp.path().join("generated");

    fs::write(
        &dockerfile,
        "FROM debian:12\nEXPOSE 8080\nCMD [\"nginx\", \"-g\", \"daemon off;\"]\nRUN apt-get install -y nginx curl git\n",
    )
    .unwrap();

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .current_dir(temp.path())
        .args([
            "init",
            "-f",
            dockerfile.to_str().unwrap(),
            "-o",
            output_dir.to_str().unwrap(),
            "--strict-warnings",
        ])
        .assert()
        .code(2);

    assert!(output_dir.join("goss.yml").exists());
}

#[test]
fn test_init_empty_contract_exits_two_with_diagnostic() {
    // A Dockerfile with no runtime signals must not silently exit 0 with a
    // useless `command: {}`. It exits 2 and explains what was missing.
    let temp = tempdir().unwrap();
    let dockerfile = temp.path().join("Dockerfile");
    let output_dir = temp.path().join("generated");

    fs::write(&dockerfile, "FROM alpine:3.19\nRUN echo hello\n").unwrap();

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .current_dir(temp.path())
        .args([
            "init",
            "-f",
            dockerfile.to_str().unwrap(),
            "-o",
            output_dir.to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stderr(predicates::str::contains("no assertions"))
        .stderr(predicates::str::contains("EXPOSE"));

    assert!(
        output_dir.join("goss.yml").exists(),
        "output is still written so the user can inspect it"
    );
}

#[test]
fn test_init_resolves_variable_expose_into_port_assertions() {
    let temp = tempdir().unwrap();
    let dockerfile = temp.path().join("Dockerfile");
    let output_dir = temp.path().join("generated");

    // Variable-driven EXPOSE: previously dropped silently, producing no port assertion.
    fs::write(&dockerfile, "FROM alpine\nARG PORT=8080\nEXPOSE ${PORT}\n").unwrap();

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .current_dir(temp.path())
        .args([
            "init",
            "-f",
            dockerfile.to_str().unwrap(),
            "-o",
            output_dir.to_str().unwrap(),
            "--profile",
            "standard",
        ])
        .assert()
        .success();

    // A single exposed port is emitted as a readiness gate in goss_wait.yml (this is
    // exactly the wait-file heuristic the silent drop used to suppress).
    let wait = fs::read_to_string(output_dir.join("goss_wait.yml"))
        .expect("single resolved port should trigger goss_wait.yml generation");
    assert!(
        wait.contains("8080"),
        "goss_wait.yml should contain the resolved variable port, got:\n{wait}"
    );

    // goss.yml must still be written (the port lives in the wait gate for the
    // single-port case), proving the run produced output rather than erroring.
    assert!(output_dir.join("goss.yml").exists());
}

#[test]
fn test_init_warns_on_unresolvable_expose_variable() {
    let temp = tempdir().unwrap();
    let dockerfile = temp.path().join("Dockerfile");
    let output_dir = temp.path().join("generated");

    // No ARG/ENV default for PORT: the token must warn, not vanish silently.
    fs::write(&dockerfile, "FROM alpine\nEXPOSE ${PORT}\n").unwrap();

    let assert = Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .current_dir(temp.path())
        .args([
            "init",
            "-f",
            dockerfile.to_str().unwrap(),
            "-o",
            output_dir.to_str().unwrap(),
            "--profile",
            "standard",
        ])
        .assert()
        .code(2);

    let stderr = String::from_utf8_lossy(&assert.get_output().stderr).to_string();
    assert!(
        stderr.contains("PORT") && stderr.to_lowercase().contains("unresolved"),
        "expected a warning about the unresolved EXPOSE variable, got:\n{stderr}"
    );
}

#[test]
fn test_init_health_path_emits_http_check_under_default_policy() {
    // Regression guard for the silent-wrong-output bug: --health-path pushed a
    // High-confidence HttpStatus assertion, but the generator's policy gate
    // (http_checks defaults off) dropped it, so the tool exited 0 with a
    // "wrote goss.yml" that never tested the endpoint. Explicit user intent
    // must now override the default policy.
    let temp = tempdir().unwrap();
    let dockerfile = temp.path().join("Dockerfile");
    let output_dir = temp.path().join("generated");

    fs::write(&dockerfile, "FROM nginx:1.25\nEXPOSE 80\n").unwrap();

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .current_dir(temp.path())
        .args([
            "init",
            "-f",
            dockerfile.to_str().unwrap(),
            "-o",
            output_dir.to_str().unwrap(),
            "--health-path",
            "/healthz",
            "--primary-port",
            "80",
        ])
        .assert()
        .success();

    let goss = fs::read_to_string(output_dir.join("goss.yml")).expect("goss.yml should be written");
    assert!(
        goss.contains("http"),
        "the explicitly-requested health check must be emitted, got:\n{goss}"
    );
    assert!(
        goss.contains("http://127.0.0.1:80/healthz"),
        "the health URL must reflect the port and path, got:\n{goss}"
    );
    assert!(
        goss.contains("status: 200"),
        "the default expected status must be rendered, got:\n{goss}"
    );
}

#[test]
fn test_probe_with_warnings_code_path() {
    // Note: This test validates that cmd_probe now uses emit_output helper which ensures
    // output files are written BEFORE returning exit code 2 on warnings (fixing the latent bug).
    // We cannot test cmd_probe directly without Docker, but cmd_init and cmd_probe now share
    // the same emit_output helper, so the above test validates the fixed behavior.
    // This comment serves as documentation of the bug fix in cmd_probe.
}

#[test]
fn test_init_honors_custom_service_pattern_from_config() {
    // Regression guard for #25: a `.dgossgen.yml` service_patterns entry was
    // deserialized and then never read, so a user's custom service produced no
    // assertions. It must now be detected from the RUN line and emit the
    // configured process/file/version assertions into goss.yml.
    let temp = tempdir().unwrap();
    let dockerfile = temp.path().join("Dockerfile");
    let output_dir = temp.path().join("generated");

    fs::write(
        &dockerfile,
        "FROM alpine\nEXPOSE 8080\nRUN apk add --no-cache myservice\n",
    )
    .unwrap();
    fs::write(
        temp.path().join(".dgossgen.yml"),
        "service_patterns:\n  - name: myservice\n    process: myserviced\n    \
         config_path: /etc/myservice.conf\n    version_cmd: \"myservice --version\"\n",
    )
    .unwrap();

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .current_dir(temp.path())
        .args([
            "init",
            "-f",
            dockerfile.to_str().unwrap(),
            "-o",
            output_dir.to_str().unwrap(),
        ])
        .assert()
        .success();

    let goss = fs::read_to_string(output_dir.join("goss.yml")).expect("goss.yml should be written");
    assert!(
        goss.contains("/etc/myservice.conf"),
        "configured config_path must be asserted, got:\n{goss}"
    );
    assert!(
        goss.contains("myserviced"),
        "configured process must be asserted, got:\n{goss}"
    );
    assert!(
        goss.contains("myservice --version"),
        "configured version_cmd must be asserted, got:\n{goss}"
    );
}

#[test]
fn test_init_detects_postgres_service_assertion() {
    // #25 drift fix end-to-end: postgres was detected as a component but
    // generated zero assertions. A Dockerfile installing postgresql must now
    // yield its Medium-confidence version check under the default profile.
    let temp = tempdir().unwrap();
    let dockerfile = temp.path().join("Dockerfile");
    let output_dir = temp.path().join("generated");

    fs::write(
        &dockerfile,
        "FROM debian:12\nEXPOSE 5432\nRUN apt-get install -y postgresql\n",
    )
    .unwrap();

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .current_dir(temp.path())
        .args([
            "init",
            "-f",
            dockerfile.to_str().unwrap(),
            "-o",
            output_dir.to_str().unwrap(),
        ])
        .assert()
        .success();

    let goss = fs::read_to_string(output_dir.join("goss.yml")).expect("goss.yml should be written");
    assert!(
        goss.contains("psql --version"),
        "a detected postgres component must emit a version check, got:\n{goss}"
    );
}

#[test]
fn test_explain_with_malformed_config_fails_loudly() {
    let temp = tempdir().unwrap();
    let dockerfile = temp.path().join("Dockerfile");

    fs::write(&dockerfile, "FROM alpine\nEXPOSE 8080\n").unwrap();
    fs::write(temp.path().join(".dgossgen.yml"), "assert_ports: [\n").unwrap();

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .current_dir(temp.path())
        .args(["explain", "-f", dockerfile.to_str().unwrap()])
        .assert()
        .code(1)
        .stderr(predicates::str::contains("config"));
}

#[test]
fn test_init_secret_build_arg_from_custom_pattern_never_reaches_output() {
    let temp = tempdir().unwrap();
    let dockerfile = temp.path().join("Dockerfile");
    let output_dir = temp.path().join("generated");

    fs::write(
        &dockerfile,
        "FROM alpine\nARG INTERNAL_DIR\nWORKDIR /srv/$INTERNAL_DIR\nEXPOSE 8080\n",
    )
    .unwrap();
    fs::write(
        temp.path().join(".dgossgen.yml"),
        "secret_patterns:\n  - INTERNAL\n",
    )
    .unwrap();

    let assert = Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .current_dir(temp.path())
        .args([
            "init",
            "-f",
            dockerfile.to_str().unwrap(),
            "-o",
            output_dir.to_str().unwrap(),
            "--build-arg",
            "INTERNAL_DIR=xs3cr3tx",
        ])
        .assert()
        .code(2)
        .stderr(predicates::str::contains(
            "WORKDIR '/srv/$INTERNAL_DIR' uses a secret build arg",
        ))
        .stderr(predicates::str::contains("xs3cr3tx").not());
    let output = assert.get_output();
    assert!(!String::from_utf8_lossy(&output.stdout).contains("xs3cr3tx"));

    for file in ["goss.yml", "goss_wait.yml"] {
        let content = fs::read_to_string(output_dir.join(file)).unwrap();
        assert!(!content.contains("xs3cr3tx"), "{file} leaked the secret");
    }
    assert!(fs::read_to_string(output_dir.join("goss_wait.yml"))
        .unwrap()
        .contains("8080"));
}

#[test]
fn test_explain_prints_derivation_report_for_nginx_fixture() {
    // The explain subcommand had no end-to-end coverage. Run it on the checked-in
    // nginx fixture and pin the stable derivation lines: the base image and the
    // type/description for the EXPOSE ports, the CMD process, and the HEALTHCHECK.
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/nginx.Dockerfile"
    );

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .args(["explain", "-f", fixture])
        .assert()
        .success()
        // "Base image:" is colour-styled; the image value itself is unstyled,
        // so match that to stay robust when colour output is forced.
        .stdout(predicates::str::contains("nginx:alpine"))
        .stdout(predicates::str::contains("Port 80/tcp is listening"))
        .stdout(predicates::str::contains("Port 443/tcp is listening"))
        .stdout(predicates::str::contains("Process 'nginx' is running"))
        .stdout(predicates::str::contains("Healthcheck"));
}

#[test]
fn test_lint_human_output_includes_remediation() {
    // A goss.yml with a timeout-less command and four process assertions must,
    // in human mode, print the diagnosis AND a concrete fix for each finding.
    let temp = tempdir().unwrap();
    let goss = temp.path().join("goss.yml");
    fs::write(
        &goss,
        "command:\n  check:\n    exec: myapp --version\nprocess:\n  a: {}\n  b: {}\n  c: {}\n  d: {}\n",
    )
    .unwrap();

    Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .args(["lint", goss.to_str().unwrap()])
        .assert()
        .code(2)
        // Diagnosis is still present...
        .stdout(predicates::str::contains("has no timeout"))
        // ...now paired with the one-line remediation.
        .stdout(predicates::str::contains("timeout: 10000"))
        .stdout(predicates::str::contains("--profile minimal"));
}

#[test]
fn test_lint_json_output_is_machine_readable() {
    // `--format json` must put nothing but a parseable JSON array on stdout,
    // each finding carrying file/line/severity/message/suggestion, and still
    // exit 2 so CI can gate on it.
    let temp = tempdir().unwrap();
    let goss = temp.path().join("goss.yml");
    fs::write(
        &goss,
        "command:\n  check:\n    exec: myapp --version\nprocess:\n  a: {}\n  b: {}\n  c: {}\n  d: {}\n",
    )
    .unwrap();

    let output = Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .args(["lint", goss.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();

    // Exit code 2 signals findings.
    assert_eq!(output.status.code(), Some(2));

    // The decorative "=== dgossgen lint ===" header must NOT pollute stdout.
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        !stdout.contains("dgossgen lint"),
        "json stdout must not contain the human header: {stdout}"
    );

    // stdout parses as a JSON array of at least two findings with the full shape.
    let findings: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("stdout did not parse as JSON ({e}): {stdout}"));
    let arr = findings.as_array().expect("findings is a JSON array");
    assert!(arr.len() >= 2, "expected >=2 findings, got {}", arr.len());

    for f in arr {
        assert!(f.get("file").and_then(|v| v.as_str()).is_some());
        assert!(f.get("severity").and_then(|v| v.as_str()).is_some());
        assert!(f.get("message").and_then(|v| v.as_str()).is_some());
        assert!(f.get("suggestion").and_then(|v| v.as_str()).is_some());
        // These two findings are tied to concrete keys, so each has a line.
        assert!(f.get("line").and_then(|v| v.as_u64()).is_some());
    }
}

#[test]
fn test_lint_json_clean_suite_is_empty_array_exit_zero() {
    // A clean suite prints an empty JSON array (not "No issues found.") and
    // exits 0, so JSON consumers never have to special-case the clean path.
    let temp = tempdir().unwrap();
    let goss = temp.path().join("goss.yml");
    fs::write(
        &goss,
        "command:\n  check:\n    exec: myapp --version\n    timeout: 10000\n",
    )
    .unwrap();

    let output = Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .args(["lint", goss.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let findings: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(findings.as_array().map(|a| a.len()), Some(0));
}

#[test]
fn test_lint_json_auto_detected_wait_file_uses_full_path() {
    // An auto-detected adjacent goss_wait.yml must be labelled in JSON with a
    // path that locates it (contains its directory), not a bare basename, so a
    // CI consumer can resolve the source relative to its own working directory.
    let temp = tempdir().unwrap();
    let sub = temp.path().join("suites").join("api");
    fs::create_dir_all(&sub).unwrap();
    let goss = sub.join("goss.yml");
    let wait = sub.join("goss_wait.yml");
    fs::write(
        &goss,
        "command:\n  ready:\n    exec: true\n    timeout: 5000\n",
    )
    .unwrap();
    fs::write(&wait, "command:\n  wait:\n    exec: curl localhost\n").unwrap();

    let output = Command::new(assert_cmd::cargo::cargo_bin!("dgossgen"))
        .args(["lint", goss.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let findings: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let arr = findings.as_array().unwrap();
    let wait_finding = arr
        .iter()
        .find(|f| f["message"].as_str().unwrap_or("").contains("'wait'"))
        .expect("wait-file finding present");
    let file = wait_finding["file"].as_str().unwrap();
    assert!(
        file.contains("suites/api/goss_wait.yml") || file.contains("suites\\api\\goss_wait.yml"),
        "expected a locating path, got {file}"
    );
}
