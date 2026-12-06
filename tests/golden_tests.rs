use dgossgen::config::PolicyConfig;
use dgossgen::extractor::{self, AssertionKind};
use dgossgen::generator;
use dgossgen::parser;
use dgossgen::Profile;

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

// --- Nginx fixture tests ---

#[test]
fn test_nginx_contract_extraction() {
    let df = parser::parse_dockerfile(&fixture_path("nginx.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    assert_eq!(contract.base_image, "nginx:alpine");
    assert_eq!(contract.exposed_ports.len(), 2);
    assert_eq!(contract.exposed_ports[0].port, 80);
    assert_eq!(contract.exposed_ports[1].port, 443);
    assert!(contract.healthcheck.is_some());

    // Should have assertions for: files, ports, healthcheck, process
    assert!(contract
        .assertions
        .iter()
        .any(|a| matches!(&a.kind, AssertionKind::PortListening { port: 80, .. })));
    assert!(contract
        .assertions
        .iter()
        .any(|a| matches!(&a.kind, AssertionKind::HealthcheckPasses { .. })));
}

#[test]
fn test_nginx_generates_wait_file() {
    let df = parser::parse_dockerfile(&fixture_path("nginx.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());
    let output = generator::generate(&contract, Profile::Standard, &PolicyConfig::default(), None);

    assert!(
        output.goss_wait_yml.is_some(),
        "nginx with healthcheck should generate wait file"
    );
    let wait = output.goss_wait_yml.unwrap();
    assert!(
        wait.contains("command:"),
        "wait file should have command section"
    );
    assert!(
        wait.contains("healthcheck"),
        "wait file should contain healthcheck"
    );
}

#[test]
fn test_nginx_goss_yml_content() {
    let df = parser::parse_dockerfile(&fixture_path("nginx.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());
    let output = generator::generate(&contract, Profile::Standard, &PolicyConfig::default(), None);

    let yml = &output.goss_yml;
    assert!(yml.contains("file:"), "should have file assertions");
    assert!(
        yml.contains("/etc/nginx/nginx.conf"),
        "should check nginx config"
    );
}

// --- Node.js multistage fixture tests ---

#[test]
fn test_node_multistage_contract() {
    let df = parser::parse_dockerfile(&fixture_path("node_multistage.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    // Should target the last stage (runtime)
    assert_eq!(contract.base_image, "node:18-alpine");
    assert_eq!(contract.workdir, Some("/app".to_string()));
    assert_eq!(contract.exposed_ports.len(), 1);
    assert_eq!(contract.exposed_ports[0].port, 3000);
    assert_eq!(contract.user, Some("appuser".to_string()));

    // Should have process assertion for "node"
    assert!(contract.assertions.iter().any(|a| matches!(
        &a.kind,
        AssertionKind::ProcessRunning { name } if name == "node"
    )));
}

#[test]
fn test_node_multistage_user_assertion() {
    let df = parser::parse_dockerfile(&fixture_path("node_multistage.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    // Should have user assertion for "appuser"
    assert!(contract.assertions.iter().any(|a| matches!(
        &a.kind,
        AssertionKind::UserExists { username } if username == "appuser"
    )));
}

#[test]
fn test_node_generates_wait_for_single_port() {
    let df = parser::parse_dockerfile(&fixture_path("node_multistage.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());
    let output = generator::generate(&contract, Profile::Standard, &PolicyConfig::default(), None);

    // With exactly one exposed port, should auto-generate wait
    assert!(
        output.goss_wait_yml.is_some(),
        "single exposed port should trigger wait file generation"
    );
}

// --- Python simple fixture tests ---

#[test]
fn test_python_simple_contract() {
    let df = parser::parse_dockerfile(&fixture_path("python_simple.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    assert_eq!(contract.base_image, "python:3.11-slim");
    assert_eq!(contract.workdir, Some("/app".to_string()));
    assert_eq!(contract.exposed_ports.len(), 1);
    assert_eq!(contract.exposed_ports[0].port, 5000);

    // Environment variables should be captured
    assert!(contract
        .env
        .iter()
        .any(|(k, v)| k == "FLASK_APP" && v == "app.py"));
}

#[test]
fn test_python_process_assertion() {
    let df = parser::parse_dockerfile(&fixture_path("python_simple.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    // CMD ["python", ...] should generate a process assertion for "python"
    assert!(contract.assertions.iter().any(|a| matches!(
        &a.kind,
        AssertionKind::ProcessRunning { name } if name == "python"
    )));
}

// --- Go minimal (scratch base) fixture tests ---

#[test]
fn test_go_minimal_contract() {
    let df = parser::parse_dockerfile(&fixture_path("go_minimal.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    assert_eq!(contract.base_image, "scratch");
    assert_eq!(contract.exposed_ports.len(), 1);
    assert_eq!(contract.exposed_ports[0].port, 8080);
    assert_eq!(contract.user, Some("65534".to_string()));

    // Numeric user should produce uid-based assertion
    assert!(contract.assertions.iter().any(|a| matches!(
        &a.kind,
        AssertionKind::CommandOutput {
            command,
            expected_output,
            ..
        } if command == "id -u" && expected_output == &vec!["65534".to_string()]
    )));
}

#[test]
fn test_go_minimal_entrypoint_process() {
    let df = parser::parse_dockerfile(&fixture_path("go_minimal.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    // ENTRYPOINT ["/server"] should generate process assertion for "server"
    assert!(contract.assertions.iter().any(|a| matches!(
        &a.kind,
        AssertionKind::ProcessRunning { name } if name == "server"
    )));
}

// --- Complex healthcheck fixture tests ---

#[test]
fn test_complex_healthcheck_contract() {
    let df = parser::parse_dockerfile(&fixture_path("complex_healthcheck.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    assert_eq!(contract.base_image, "ubuntu:22.04");
    assert_eq!(contract.workdir, Some("/var/www/html".to_string()));
    assert_eq!(contract.user, Some("www-data".to_string()));
    assert!(contract.healthcheck.is_some());
    assert_eq!(contract.volumes.len(), 2);
    assert_eq!(contract.exposed_ports.len(), 1);
    assert_eq!(contract.exposed_ports[0].port, 8080);
}

#[test]
fn test_complex_healthcheck_entrypoint_script_detection() {
    let df = parser::parse_dockerfile(&fixture_path("complex_healthcheck.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    // Should detect the entrypoint script and assert it exists with executable permission
    let entrypoint_assertions: Vec<_> = contract
        .assertions
        .iter()
        .filter(|a| {
            matches!(
                &a.kind,
                AssertionKind::FileExists { path, mode, .. }
                    if path == "/docker-entrypoint.sh" && mode.as_deref() == Some("0755")
            )
        })
        .collect();
    assert_eq!(entrypoint_assertions.len(), 1);
}

#[test]
fn test_complex_healthcheck_service_detection() {
    let df = parser::parse_dockerfile(&fixture_path("complex_healthcheck.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    // Should detect nginx installation and generate service-specific checks
    assert!(contract.assertions.iter().any(|a| matches!(
        &a.kind,
        AssertionKind::FileExists { path, .. } if path == "/etc/nginx/nginx.conf"
    )));
    assert!(contract.assertions.iter().any(|a| matches!(
        &a.kind,
        AssertionKind::CommandExit { command, .. } if command == "nginx -v"
    )));
}

#[test]
fn test_healthcheck_unknown_flag_not_in_wait_file() {
    // A HEALTHCHECK using --start-interval (Docker Engine 25+) must yield a
    // wait-file command with no flag tokens and no literal CMD keyword, so the
    // generated readiness gate can actually pass.
    let df =
        parser::parse_dockerfile(&fixture_path("healthcheck_start_interval.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());
    let output = generator::generate(&contract, Profile::Standard, &PolicyConfig::default(), None);

    let wait = output
        .goss_wait_yml
        .expect("healthcheck fixture should generate a wait file");
    assert!(
        wait.contains("healthcheck"),
        "wait file should contain the healthcheck command"
    );
    assert!(
        wait.contains("curl -f http://localhost:8080/"),
        "wait file should carry the real healthcheck command, got:\n{wait}"
    );

    // The assertions below target the executable command line specifically,
    // not the whole file: provenance comments legitimately echo the source
    // `HEALTHCHECK CMD ...` instruction, but neither the unknown flag nor the
    // literal `CMD` keyword may leak into the `exec:` value goss actually runs.
    let exec_line = wait
        .lines()
        .find(|l| l.trim_start().starts_with("exec:"))
        .expect("wait file should have an exec line for the healthcheck");
    assert!(
        !exec_line.contains("--start-interval"),
        "unknown flag must not leak into the wait command, got:\n{exec_line}"
    );
    assert!(
        !exec_line.contains("CMD"),
        "literal CMD keyword must not leak into the wait command, got:\n{exec_line}"
    );
}

// --- Profile behavior tests ---

#[test]
fn test_minimal_profile_skips_low_confidence() {
    let df = parser::parse_dockerfile(&fixture_path("complex_healthcheck.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    let output_strict =
        generator::generate(&contract, Profile::Strict, &PolicyConfig::default(), None);
    let output_minimal =
        generator::generate(&contract, Profile::Minimal, &PolicyConfig::default(), None);

    // Strict profile should include more assertions (or equal) than minimal
    let strict_lines = output_strict.goss_yml.lines().count();
    let minimal_lines = output_minimal.goss_yml.lines().count();
    assert!(
        strict_lines >= minimal_lines,
        "strict ({}) should have >= assertions than minimal ({})",
        strict_lines,
        minimal_lines
    );
}

// --- Idempotence tests ---

#[test]
fn test_generation_is_idempotent() {
    let df = parser::parse_dockerfile(&fixture_path("nginx.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());
    let policy = PolicyConfig::default();

    let output1 = generator::generate(&contract, Profile::Standard, &policy, None);
    let output2 = generator::generate(&contract, Profile::Standard, &policy, None);

    assert_eq!(
        output1.goss_yml, output2.goss_yml,
        "goss.yml should be idempotent"
    );
    assert_eq!(
        output1.goss_wait_yml, output2.goss_wait_yml,
        "goss_wait.yml should be idempotent"
    );
}

// --- Stable ordering test ---

#[test]
fn test_output_has_stable_ordering() {
    let df = parser::parse_dockerfile(&fixture_path("complex_healthcheck.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());
    let policy = PolicyConfig::default();

    let output = generator::generate(&contract, Profile::Standard, &policy, None);
    let yml = &output.goss_yml;

    // Port assertions are partitioned into the wait file, so the main goss.yml
    // never carries a `port:` section — the previous version of this test
    // guarded its assertions on `port:` appearing here and so never actually
    // ran. Assert the section order that genuinely exists in the main file:
    // `file` precedes `command`.
    let file_pos = yml
        .find("file:")
        .expect("complex_healthcheck main file should have a file section");
    let command_pos = yml
        .find("command:")
        .expect("complex_healthcheck main file should have a command section");
    assert!(
        file_pos < command_pos,
        "file section should come before command section in:\n{yml}"
    );
    assert!(
        !yml.contains("\nport:"),
        "port assertions belong in the wait file, not goss.yml:\n{yml}"
    );

    // Port readiness lives in the wait file; assert it is present there.
    let wait = output
        .goss_wait_yml
        .expect("a healthcheck + single port should produce a wait file");
    assert!(
        wait.contains("port:"),
        "wait file should carry the port readiness gate:\n{wait}"
    );
    assert!(
        wait.contains("tcp:8080"),
        "wait file should gate on the exposed port:\n{wait}"
    );
}

// --- No-wait / force-wait tests ---

#[test]
fn test_no_wait_flag() {
    let df = parser::parse_dockerfile(&fixture_path("nginx.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());
    let output = generator::generate(
        &contract,
        Profile::Standard,
        &PolicyConfig::default(),
        Some(false),
    );

    assert!(
        output.goss_wait_yml.is_none(),
        "--no-wait should suppress wait file"
    );
}

#[test]
fn test_force_wait_flag() {
    let df = parser::parse_dockerfile(&fixture_path("python_simple.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());
    let output = generator::generate(
        &contract,
        Profile::Standard,
        &PolicyConfig::default(),
        Some(true),
    );

    assert!(
        output.goss_wait_yml.is_some(),
        "--force-wait should always generate wait file"
    );
}

// --- PHP Composer fixture tests ---

#[test]
fn test_php_composer_contract() {
    let df = parser::parse_dockerfile(&fixture_path("php_composer.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    assert_eq!(contract.base_image, "php:8.2-fpm");
    assert_eq!(contract.workdir, Some("/var/www/html".to_string()));
    assert_eq!(contract.exposed_ports.len(), 1);
    assert_eq!(contract.exposed_ports[0].port, 9000);
}

#[test]
fn test_php_composer_package_detection() {
    let df = parser::parse_dockerfile(&fixture_path("php_composer.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    // Should detect monolog/monolog from composer require
    assert!(
        contract.assertions.iter().any(|a| matches!(
            &a.kind,
            AssertionKind::PackageInstalled {
                package,
                manager: extractor::PackageManager::Composer,
                ..
            } if package == "monolog/monolog"
        )),
        "should detect composer require monolog/monolog"
    );
}

#[test]
fn test_php_composer_apt_packages_detected() {
    let df = parser::parse_dockerfile(&fixture_path("php_composer.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    // Should detect git and unzip from apt-get install
    assert!(contract.assertions.iter().any(|a| matches!(
        &a.kind,
        AssertionKind::PackageInstalled {
            package,
            manager: extractor::PackageManager::Apt,
            version_cmd: Some(_),
        } if package == "git"
    )));
    assert!(contract.assertions.iter().any(|a| matches!(
        &a.kind,
        AssertionKind::PackageInstalled {
            package,
            manager: extractor::PackageManager::Apt,
            ..
        } if package == "unzip"
    )));
}

#[test]
fn test_php_composer_goss_output() {
    let df = parser::parse_dockerfile(&fixture_path("php_composer.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());
    let output = generator::generate(&contract, Profile::Strict, &PolicyConfig::default(), None);

    let yml = &output.goss_yml;
    assert!(
        yml.contains("composer show 'monolog/monolog'"),
        "should generate composer show check for monolog"
    );
    assert!(
        yml.contains("dpkg -s git"),
        "should generate dpkg check for git"
    );
}

// --- Multiple same-manager install tests ---

#[test]
fn test_multiple_apt_installs_across_continuation() {
    // A backslash-continued RUN chaining two apt-get install invocations of the
    // same manager should yield PackageInstalled assertions for both packages
    // after continuation merging. Regression test for issue #9.
    let content = "FROM debian:12\n\
RUN apt-get update && \\\n\
    apt-get install -y git && \\\n\
    apt-get install -y jq\n";
    let df = parser::parse_dockerfile_content(content).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    assert!(
        contract.assertions.iter().any(|a| matches!(
            &a.kind,
            AssertionKind::PackageInstalled {
                package,
                manager: extractor::PackageManager::Apt,
                ..
            } if package == "git"
        )),
        "first apt-get install (git) should be detected"
    );
    assert!(
        contract.assertions.iter().any(|a| matches!(
            &a.kind,
            AssertionKind::PackageInstalled {
                package,
                manager: extractor::PackageManager::Apt,
                ..
            } if package == "jq"
        )),
        "second apt-get install (jq) should also be detected"
    );
}

#[test]
fn test_multiple_installs_appear_in_rendered_goss_yml() {
    let content = "FROM debian:12\n\
RUN apt-get update && \\\n\
    apt-get install -y git && \\\n\
    apt-get install -y jq\n";
    let df = parser::parse_dockerfile_content(content).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());
    let output = generator::generate(&contract, Profile::Strict, &PolicyConfig::default(), None);

    let yml = &output.goss_yml;
    assert!(
        yml.contains("dpkg -s git"),
        "rendered goss.yml should contain a check for git"
    );
    assert!(
        yml.contains("dpkg -s jq"),
        "rendered goss.yml should contain a check for the second install (jq)"
    );
}

// --- Last-wins CMD/ENTRYPOINT semantics ---

#[test]
fn test_cmd_before_entrypoint_process_names_entrypoint_binary() {
    let df = parser::parse_dockerfile(&fixture_path("cmd_before_entrypoint.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    // Contract-level: exactly one process assertion, named after the entrypoint binary;
    // the CMD flag `--port` must not appear as a process.
    let procs: Vec<_> = contract
        .assertions
        .iter()
        .filter_map(|a| match &a.kind {
            AssertionKind::ProcessRunning { name } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        procs,
        vec!["server"],
        "process should be the entrypoint binary"
    );

    // Rendered output: the process section names `server`, never `--port`.
    let output = generator::generate(&contract, Profile::Strict, &PolicyConfig::default(), None);
    let yml = &output.goss_yml;
    assert!(
        yml.contains("process:") && yml.contains("server"),
        "goss.yml process section should name the entrypoint binary:\n{}",
        yml
    );
    assert!(
        !yml.contains("--port"),
        "goss.yml must not contain a process assertion for the CMD flag:\n{}",
        yml
    );
}

// --- Variable-driven / range EXPOSE fixture tests ---

#[test]
fn test_variable_port_contract_resolves_exposed_port() {
    let df = parser::parse_dockerfile(&fixture_path("variable_port.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    // ARG PORT=8000 flows into ENV APP_PORT, which drives EXPOSE ${APP_PORT}.
    assert_eq!(contract.exposed_ports.len(), 1);
    assert_eq!(contract.exposed_ports[0].port, 8000);
    assert!(
        contract.warnings.is_empty(),
        "a resolvable variable port should not warn"
    );
    assert!(contract
        .assertions
        .iter()
        .any(|a| matches!(&a.kind, AssertionKind::PortListening { port: 8000, .. })));
}

#[test]
fn test_variable_port_generates_single_port_wait_file() {
    let df = parser::parse_dockerfile(&fixture_path("variable_port.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());
    let output = generator::generate(&contract, Profile::Standard, &PolicyConfig::default(), None);

    // The single-port wait-file auto-generation heuristic must still fire once the
    // variable EXPOSE resolves to exactly one port.
    let wait = output
        .goss_wait_yml
        .expect("single resolved port should trigger wait-file auto-generation");
    assert!(
        wait.contains("8000"),
        "wait file should reference port 8000"
    );
    assert!(
        wait.contains("port:"),
        "wait file should contain a port readiness gate"
    );
}

// --- Secret redaction tests ---

fn generated_text(
    contract: &extractor::RuntimeContract,
    output: &generator::GeneratorOutput,
) -> String {
    let mut haystack = output.goss_yml.clone();
    if let Some(wait) = &output.goss_wait_yml {
        haystack.push_str(wait);
    }
    for line in output.warnings.iter().chain(&output.notes) {
        haystack.push_str(line);
    }
    haystack.push_str(&format!("{contract:?}"));
    haystack
}

fn env_value<'a>(contract: &'a extractor::RuntimeContract, key: &str) -> Option<&'a str> {
    contract
        .env
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

#[test]
fn test_secret_build_args_never_reach_generated_output() {
    let content = r#"
FROM alpine
ARG DB_PASSWORD
ARG API_TOKEN
ENV API_TOKEN=$API_TOKEN
ENV DSN=/srv/$DB_PASSWORD
WORKDIR $DSN
COPY app.conf /etc/$DB_PASSWORD/
USER $DB_PASSWORD
EXPOSE $API_TOKEN
EXPOSE 8080
"#;
    let df = parser::parse_dockerfile_content(content).unwrap();
    let policy = PolicyConfig::default();
    let build_args = vec![
        ("DB_PASSWORD".to_string(), "s3cr3tvalue".to_string()),
        ("API_TOKEN".to_string(), "4242".to_string()),
    ];
    let contract = extractor::extract_contract(&df, None, &build_args, &policy);
    let output = generator::generate(&contract, Profile::Standard, &policy, None);

    let haystack = generated_text(&contract, &output);
    for secret in ["s3cr3tvalue", "4242"] {
        assert!(
            !haystack.contains(secret),
            "secret value {secret:?} leaked into generated output: {haystack}"
        );
    }

    let wait = output.goss_wait_yml.as_deref().unwrap_or_default();
    assert!(wait.contains("tcp:8080"), "benign port lost: {wait}");
    assert_eq!(env_value(&contract, "API_TOKEN"), Some("***REDACTED***"));
    assert_eq!(env_value(&contract, "DSN"), Some("***REDACTED***"));
    for raw in [
        "WORKDIR '$DSN'",
        "COPY destination '/etc/$DB_PASSWORD/'",
        "USER '$DB_PASSWORD'",
        "EXPOSE '$API_TOKEN'",
    ] {
        assert!(
            output
                .warnings
                .iter()
                .any(|w| w.starts_with(raw) && w.contains("secret build arg")),
            "missing secret-drop warning for {raw}: {:?}",
            output.warnings
        );
    }
}

#[test]
fn test_secret_like_names_defined_in_dockerfile_resolve_normally() {
    let content = r#"
FROM alpine
ENV KEYCLOAK_HOME=/opt/keycloak
WORKDIR $KEYCLOAK_HOME
ENV AUTH_PORT=8080
EXPOSE $AUTH_PORT
"#;
    let df = parser::parse_dockerfile_content(content).unwrap();
    let policy = PolicyConfig::default();
    let contract = extractor::extract_contract(&df, None, &[], &policy);
    let output = generator::generate(&contract, Profile::Standard, &policy, None);

    assert!(
        output.goss_yml.contains("/opt/keycloak"),
        "{}",
        output.goss_yml
    );
    let wait = output.goss_wait_yml.as_deref().unwrap_or_default();
    assert!(wait.contains("tcp:8080"), "{wait}");
    let generated = format!("{}{wait}", output.goss_yml);
    assert!(!generated.contains("REDACTED"), "{generated}");
    assert!(output.warnings.is_empty(), "{:?}", output.warnings);
}

#[test]
fn test_secret_named_build_arg_port_is_dropped_with_warning() {
    let content = "FROM alpine\nARG AUTH_PORT\nEXPOSE $AUTH_PORT\n";
    let df = parser::parse_dockerfile_content(content).unwrap();
    let policy = PolicyConfig::default();
    let build_args = vec![("AUTH_PORT".to_string(), "8080".to_string())];
    let contract = extractor::extract_contract(&df, None, &build_args, &policy);
    let output = generator::generate(&contract, Profile::Standard, &policy, None);

    assert!(!generated_text(&contract, &output).contains("8080"));
    assert!(output
        .warnings
        .iter()
        .any(|w| w == "EXPOSE '$AUTH_PORT' uses a secret build arg; no port assertion generated"));
}

#[test]
fn test_custom_secret_patterns_feed_redaction_end_to_end() {
    let content = r#"
FROM alpine
ENV INTERNAL_URL=https://svc.internal:9000
ENV APP_PORT=3000
"#;
    let df = parser::parse_dockerfile_content(content).unwrap();
    let policy = PolicyConfig {
        secret_patterns: vec!["INTERNAL".to_string()],
        ..PolicyConfig::default()
    };
    let contract = extractor::extract_contract(&df, None, &[], &policy);

    let env_value = |key: &str| {
        contract
            .env
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(env_value("INTERNAL_URL"), Some("***REDACTED***"));
    assert_eq!(env_value("APP_PORT"), Some("3000"));
    assert!(
        !contract.env.iter().any(|(_, v)| v.contains("svc.internal")),
        "custom-pattern secret value must not survive in the contract"
    );
}

// --- Heredoc fixture tests (issue #19) ---

#[test]
fn test_heredoc_run_body_yields_package_assertions() {
    // The apk installs live inside a `RUN <<EOF` heredoc body. Before heredoc
    // support the body was invisible to the RUN heuristics and no package
    // assertion was produced.
    let df = parser::parse_dockerfile(&fixture_path("heredoc.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    for pkg in ["nginx", "curl"] {
        assert!(
            contract.assertions.iter().any(|a| matches!(
                &a.kind,
                AssertionKind::PackageInstalled { package, .. } if package == pkg
            )),
            "expected a PackageInstalled assertion for `{pkg}` from the RUN heredoc body"
        );
    }
}

#[test]
fn test_heredoc_copy_body_does_not_fabricate_assertions() {
    // The COPY heredoc body contains `user nginx;`, which starts with a
    // Dockerfile keyword. It must be treated as file content, not re-parsed into
    // a USER instruction / UserExists assertion.
    let df = parser::parse_dockerfile(&fixture_path("heredoc.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    assert!(
        contract.user.is_none(),
        "COPY heredoc body was fabricated into a USER instruction: {:?}",
        contract.user
    );
    assert!(
        !contract
            .assertions
            .iter()
            .any(|a| matches!(&a.kind, AssertionKind::UserExists { .. })),
        "COPY heredoc body fabricated a UserExists assertion"
    );

    // The COPY destination itself is still recognized as a written file.
    assert!(
        contract.assertions.iter().any(|a| matches!(
            &a.kind,
            AssertionKind::FileExists { path, .. } if path == "/etc/nginx/nginx.conf"
        )),
        "COPY heredoc destination should still yield a FileExists assertion"
    );
}

#[test]
fn test_heredoc_end_to_end_output_has_no_phantom_user() {
    let df = parser::parse_dockerfile(&fixture_path("heredoc.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());
    let output = generator::generate(&contract, Profile::Standard, &PolicyConfig::default(), None);

    // Real evidence survives to the generated file...
    assert!(
        output.goss_yml.contains("nginx"),
        "generated goss.yml should mention nginx from the heredoc install"
    );
    // ...and the fabricated user never reaches it.
    assert!(
        !output.goss_yml.contains("user:"),
        "generated goss.yml must not contain a phantom user resource: {}",
        output.goss_yml
    );

    let parsed: Result<serde_json::Value, _> = serde_saphyr::from_str(&output.goss_yml);
    assert!(parsed.is_ok(), "generated goss.yml should be valid YAML");
}

#[test]
fn test_data_heredoc_produces_no_phantom_package() {
    // A redirected RUN heredoc writes file content, not shell. Even though the
    // body mentions `apt-get install` and `nginx`, no package/service assertion
    // may be fabricated from it end-to-end.
    let content = "\
FROM alpine
RUN cat <<EOF > /etc/motd
welcome, run: apt-get install -y ghost-package
you can reach nginx at :80
EOF
EXPOSE 80
";
    let df = parser::parse_dockerfile_content(content).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());

    assert!(
        !contract.assertions.iter().any(|a| matches!(
            &a.kind,
            AssertionKind::PackageInstalled { package, .. } if package == "ghost-package"
        )),
        "a package assertion was fabricated from heredoc file content"
    );
    // The real EXPOSE after the heredoc still survives.
    assert!(
        contract
            .assertions
            .iter()
            .any(|a| matches!(&a.kind, AssertionKind::PortListening { port: 80, .. })),
        "EXPOSE after the heredoc was lost"
    );
}

// --- YAML validity tests ---

#[test]
fn test_output_is_parseable_yaml() {
    let df = parser::parse_dockerfile(&fixture_path("nginx.Dockerfile")).unwrap();
    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());
    let output = generator::generate(&contract, Profile::Standard, &PolicyConfig::default(), None);

    let parsed: Result<serde_json::Value, _> = serde_saphyr::from_str(&output.goss_yml);
    assert!(parsed.is_ok(), "generated goss.yml should be valid YAML");
}

// --- Windows `# escape=` directive (issue #57) ---

#[test]
fn test_windows_escape_directive_fixture() {
    // A backtick-escaped Windows Dockerfile: trailing backslashes are literal
    // path separators, not line continuations, so each instruction is parsed
    // independently and EXPOSE is not swallowed into the WORKDIR argument.
    let df = parser::parse_dockerfile(&fixture_path("windows_escape.Dockerfile")).unwrap();
    assert_eq!(df.escape, '`');

    let contract = extractor::extract_contract(&df, None, &[], &PolicyConfig::default());
    assert!(
        contract.exposed_ports.iter().any(|p| p.port == 8080),
        "EXPOSE 8080 should survive as its own instruction, got: {:?}",
        contract.exposed_ports
    );

    // No assertion path should carry text folded from a following instruction.
    let bad: Vec<_> = contract
        .assertions
        .iter()
        .filter_map(|a| match &a.kind {
            AssertionKind::FileExists { path, .. } => {
                (path.contains("EXPOSE") || path.contains("COPY")).then(|| path.clone())
            }
            _ => None,
        })
        .collect();
    assert!(
        bad.is_empty(),
        "instruction text leaked into a path: {bad:?}"
    );

    // The generated YAML is still valid.
    let output = generator::generate(&contract, Profile::Standard, &PolicyConfig::default(), None);
    let parsed: Result<serde_json::Value, _> = serde_saphyr::from_str(&output.goss_yml);
    assert!(parsed.is_ok(), "generated goss.yml should be valid YAML");
}
