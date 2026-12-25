mod render;

// Public surface: `generate` and the `GeneratorOutput`/`GossResource` types
// defined below, plus the render entry points. Named re-exports replace the
// blanket glob.
pub use render::{render_goss, render_goss_wait, render_goss_wait_minimal};

use crate::config::PolicyConfig;
use crate::extractor::{
    is_shell_interpreter, AssertionKind, ContractAssertion, PackageManager, RuntimeContract,
};
use crate::{Confidence, FileType, Profile};

/// Output of the goss generator.
#[derive(Debug)]
pub struct GeneratorOutput {
    pub goss_yml: String,
    pub goss_wait_yml: Option<String>,
    /// Genuine anomalies that should influence the exit code (e.g. an empty
    /// contract that produces a `goss.yml` asserting nothing).
    pub warnings: Vec<String>,
    /// Informational notes about routine, expected behavior — chiefly
    /// assertions dropped because they fell below the profile's confidence
    /// cutoff. Notes are surfaced to the user but do not, on their own, affect
    /// the exit code (unless `--strict-warnings` is requested).
    pub notes: Vec<String>,
}

/// Generate goss.yml and optional goss_wait.yml from a RuntimeContract.
pub fn generate(
    contract: &RuntimeContract,
    profile: Profile,
    policy: &PolicyConfig,
    force_wait: Option<bool>,
    primary_port: Option<u16>,
) -> GeneratorOutput {
    let min_confidence = match profile {
        Profile::Minimal => Confidence::High,
        Profile::Standard => Confidence::Medium,
        Profile::Strict => Confidence::Low,
    };

    // Seed with diagnostics raised during extraction (e.g. dropped EXPOSE tokens)
    // so they surface to the user instead of being silently discarded.
    let mut warnings = contract.warnings.clone();
    let mut notes = Vec::new();

    // Partition assertions into wait vs. main
    let (wait_assertions, main_assertions): (Vec<_>, Vec<_>) = contract
        .assertions
        .iter()
        .partition(|a| is_wait_assertion(a));

    // When the user names a primary service port with `--primary-port`, the
    // readiness gate should wait on *that* one service port rather than every
    // exposed port. An explicit primary port is authoritative user intent, so it
    // always resolves to a gate: the protocol is taken from a matching
    // `PortListening` signal (EXPOSE or probe-discovered, preferring tcp when a
    // port number is exposed on several protocols), and defaults to tcp when the
    // port is named but never exposed — the user asked to wait on it, so honoring
    // that is not "inventing" a gate, it is the whole point of the flag. Leaving
    // it unresolved would silently drop explicit input, the very bug #21 is about.
    let primary_gate: Option<(u16, crate::Protocol)> = primary_port.map(|p| {
        let protocol = wait_assertions
            .iter()
            .filter_map(|a| match &a.kind {
                AssertionKind::PortListening { protocol, port } if *port == p => Some(*protocol),
                _ => None,
            })
            .min_by_key(|protocol| u8::from(*protocol != crate::Protocol::Tcp))
            .unwrap_or(crate::Protocol::Tcp);
        (p, protocol)
    });

    // Determine if we should generate goss_wait.yml
    let should_generate_wait = match force_wait {
        Some(true) => true,
        Some(false) => false,
        None => {
            // Auto-detect: a healthcheck, exactly one exposed port, any wait
            // assertion, or an explicit --primary-port (authoritative intent to
            // gate on a specific port) each warrant a readiness gate.
            contract.healthcheck.is_some()
                || contract.exposed_ports.len() == 1
                || !wait_assertions.is_empty()
                || primary_gate.is_some()
        }
    };

    // Build goss_wait.yml
    let goss_wait_yml = if should_generate_wait {
        let wait_resources = if let Some((port, protocol)) = &primary_gate {
            // Narrow the port readiness gate to the single named service port:
            // drop every `PortListening` signal from the confidence-filtered
            // build (other ports should not gate), then add the primary port
            // back explicitly. An explicit `--primary-port` is user intent, so
            // its gate is unconditional — it bypasses confidence filtering and
            // the ports policy (mirroring how `--health-path` overrides the
            // http-checks policy) and is added independently of any other
            // readiness resource, so a HEALTHCHECK command or an ENTRYPOINT
            // process check can never mask it. Non-port wait assertions are kept.
            let build_assertions: Vec<&ContractAssertion> = wait_assertions
                .iter()
                .copied()
                .filter(|a| !matches!(a.kind, AssertionKind::PortListening { .. }))
                .collect();
            let mut resources = build_wait_resources(
                &build_assertions,
                contract,
                min_confidence,
                policy,
                &mut notes,
            );
            resources.push(GossResource::Port {
                address: format!("{protocol}:{port}"),
                listening: true,
                provenance: "CLI: --primary-port".to_string(),
                confidence: Confidence::High,
            });
            resources
        } else {
            build_wait_resources(
                &wait_assertions,
                contract,
                min_confidence,
                policy,
                &mut notes,
            )
        };
        if wait_resources.is_empty() {
            // Generate a minimal viable wait from the first exposed port. Only
            // reached without a primary gate (an explicit primary port always
            // produces a non-empty resource set above), preserving pre-flag
            // behavior.
            contract
                .exposed_ports
                .first()
                .map(|ep| render_goss_wait_minimal(ep.port, ep.protocol))
        } else {
            Some(render_goss_wait(&wait_resources))
        }
    } else {
        None
    };

    // Build goss.yml
    let main_resources = build_main_resources(
        &main_assertions,
        min_confidence,
        profile,
        policy,
        &mut notes,
    );

    // A run that produces no assertions at all — an empty goss.yml AND no
    // readiness gate — is a genuine anomaly, not routine filtering: dgoss would
    // "pass" while asserting nothing. Surface it as a warning (exit 2) with
    // guidance, rather than silently writing a bare `command: {}` and exiting 0.
    //
    // A contract whose only signal is a port or a healthcheck yields an empty
    // main file but a fully valid `goss_wait.yml`; that is NOT an anomaly, so
    // the wait file must be considered here (`goss_wait.yml` is `Some` only when
    // it carries at least one resource).
    if main_resources.is_empty() && goss_wait_yml.is_none() {
        warnings.push(empty_contract_diagnostic(contract, profile));
    }

    let goss_yml = render_goss(&main_resources);

    GeneratorOutput {
        goss_yml,
        goss_wait_yml,
        warnings,
        notes,
    }
}

/// Build a diagnostic message explaining why `goss.yml` ended up empty and how
/// to fix it, tailored to whether the Dockerfile carried any runtime signals.
fn empty_contract_diagnostic(contract: &RuntimeContract, profile: Profile) -> String {
    let has_signals = !contract.exposed_ports.is_empty()
        || contract.cmd.is_some()
        || contract.entrypoint.is_some()
        || contract.healthcheck.is_some()
        || contract.assertions.iter().any(|a| !is_wait_assertion(a));

    if has_signals {
        // Signals were declared but nothing survived to the output. The cause
        // may be confidence filtering, a policy toggle (.dgossgen.yml, e.g.
        // http_checks defaults off), or --no-wait suppressing a readiness gate,
        // so the message enumerates the levers rather than asserting one cause.
        format!(
            "goss.yml has no assertions: the Dockerfile's runtime signals were all \
             filtered out — below the '{profile}' profile's confidence cutoff, \
             disabled by policy (.dgossgen.yml), or suppressed by --no-wait. Relax \
             filtering with --profile strict, enable the relevant checks in \
             .dgossgen.yml, drop --no-wait, refine interactively with \
             --interactive, or gather runtime evidence with the `probe` subcommand."
        )
    } else {
        // No runtime signals at all. Advise levers that produce a main-file
        // assertion: a CMD/ENTRYPOINT yields a process check, an EXPOSE yields
        // a readiness gate, and --health-path now emits an HTTP check on its
        // own (explicit user intent overrides the default http_checks policy).
        "goss.yml has no assertions: no EXPOSE, CMD, ENTRYPOINT, or HEALTHCHECK \
         was found, so there is nothing to assert. Add a CMD/ENTRYPOINT (a \
         process check) or an EXPOSE (a readiness gate) to the image, gather \
         runtime evidence with the `probe` subcommand, or supply a health \
         endpoint with --health-path."
            .to_string()
    }
}

/// Determine if an assertion belongs in goss_wait.yml (readiness gate).
fn is_wait_assertion(assertion: &ContractAssertion) -> bool {
    matches!(
        assertion.kind,
        AssertionKind::HealthcheckPasses { .. } | AssertionKind::PortListening { .. }
    )
}

/// Returns `true` if the assertion passes the confidence threshold; records an
/// informational note if not. Confidence filtering is routine, documented
/// behavior, so a skip is a note rather than a warning and does not affect the
/// exit code.
fn passes_confidence(
    assertion: &ContractAssertion,
    min_confidence: Confidence,
    context: &str,
    notes: &mut Vec<String>,
) -> bool {
    if assertion.confidence < min_confidence {
        notes.push(format!(
            "Skipped {} (confidence too low): {}",
            context, assertion.provenance
        ));
        false
    } else {
        true
    }
}

/// Build wait file resources.
fn build_wait_resources(
    assertions: &[&ContractAssertion],
    contract: &RuntimeContract,
    min_confidence: Confidence,
    policy: &PolicyConfig,
    notes: &mut Vec<String>,
) -> Vec<GossResource> {
    let mut resources = Vec::new();

    // Healthcheck-derived command (highest priority)
    for assertion in assertions {
        if !passes_confidence(assertion, min_confidence, "wait assertion", notes) {
            continue;
        }

        match &assertion.kind {
            AssertionKind::HealthcheckPasses { command } => {
                resources.push(GossResource::Command {
                    name: "healthcheck".to_string(),
                    command: sanitize_command(command),
                    exit_status: 0,
                    stdout: Vec::new(),
                    timeout: 5000,
                    provenance: assertion.provenance.clone(),
                    confidence: assertion.confidence,
                });
            }
            AssertionKind::PortListening { protocol, port } if policy.assert_ports_enabled() => {
                resources.push(GossResource::Port {
                    address: format!("{}:{}", protocol, port),
                    listening: true,
                    provenance: assertion.provenance.clone(),
                    confidence: assertion.confidence,
                });
            }
            _ => {}
        }
    }

    // If no healthcheck but we have process info, add a process readiness check
    // synthesized from the entrypoint. This is still a process assertion, so it
    // must honor the process policy (like `build_main_resources`) and must not
    // resurrect a process the user dropped: fire only when the contract still
    // carries a `ProcessRunning` assertion for that binary (the extractor emits
    // one for every entrypoint, and the interactive "reject process" prompt
    // removes it). Otherwise forcing a wait file — e.g. via an explicit
    // `--primary-port` — would smuggle in a process check the policy disables or
    // the user declined.
    let needs_process_fallback = resources.is_empty()
        || !resources
            .iter()
            .any(|r| matches!(r, GossResource::Command { .. }));
    if needs_process_fallback && policy.assert_process_enabled() {
        if let Some(ep) = &contract.entrypoint {
            if let Some(binary) = ep.primary_binary() {
                let process_asserted = contract.assertions.iter().any(|a| {
                    matches!(&a.kind, AssertionKind::ProcessRunning { name } if *name == binary)
                });
                if !is_shell_interpreter(&binary) && process_asserted {
                    resources.push(GossResource::Process {
                        name: binary,
                        running: true,
                        provenance: "ENTRYPOINT (wait gate)".to_string(),
                        confidence: Confidence::Medium,
                    });
                }
            }
        }
    }

    resources
}

/// Build main goss.yml resources.
fn build_main_resources(
    assertions: &[&ContractAssertion],
    min_confidence: Confidence,
    profile: Profile,
    policy: &PolicyConfig,
    notes: &mut Vec<String>,
) -> Vec<GossResource> {
    let mut resources = Vec::new();

    for assertion in assertions {
        if !passes_confidence(assertion, min_confidence, "assertion", notes) {
            continue;
        }

        match &assertion.kind {
            AssertionKind::FileExists {
                path,
                filetype,
                mode,
            } => {
                // In minimal profile, skip mode assertions
                let effective_mode = if profile == Profile::Minimal {
                    None
                } else if policy.assert_file_modes {
                    mode.clone()
                } else {
                    None
                };

                resources.push(GossResource::File {
                    path: path.clone(),
                    exists: true,
                    filetype: *filetype,
                    mode: effective_mode,
                    provenance: assertion.provenance.clone(),
                    confidence: assertion.confidence,
                });
            }

            AssertionKind::ProcessRunning { name } => {
                if policy.assert_process_enabled() {
                    resources.push(GossResource::Process {
                        name: name.clone(),
                        running: true,
                        provenance: assertion.provenance.clone(),
                        confidence: assertion.confidence,
                    });
                }
            }

            AssertionKind::CommandExit {
                command,
                exit_status,
            } => {
                resources.push(GossResource::Command {
                    name: command_to_name(command),
                    command: sanitize_command(command),
                    exit_status: *exit_status,
                    stdout: Vec::new(),
                    timeout: 10000,
                    provenance: assertion.provenance.clone(),
                    confidence: assertion.confidence,
                });
            }

            AssertionKind::CommandOutput {
                command,
                exit_status,
                expected_output,
            } => {
                resources.push(GossResource::Command {
                    name: command_to_name(command),
                    command: sanitize_command(command),
                    exit_status: *exit_status,
                    stdout: expected_output.clone(),
                    timeout: 10000,
                    provenance: assertion.provenance.clone(),
                    confidence: assertion.confidence,
                });
            }

            AssertionKind::UserExists { username } => {
                resources.push(GossResource::Command {
                    name: format!("user-{}-exists", username),
                    command: format!("getent passwd {}", sanitize_shell_arg(username)),
                    exit_status: 0,
                    stdout: Vec::new(),
                    timeout: 5000,
                    provenance: assertion.provenance.clone(),
                    confidence: assertion.confidence,
                });
            }

            AssertionKind::PortListening { .. } => {
                // Unreachable in practice: `generate` partitions every
                // `PortListening` assertion into the wait file via
                // `is_wait_assertion` before this function runs, so port
                // readiness is asserted in goss_wait.yml, not the main file.
                // Kept as an explicit no-op to preserve match exhaustiveness
                // and document the routing.
            }

            AssertionKind::HttpStatus { url, status } => {
                // HTTP checks are gated off by default policy, but an assertion
                // the user explicitly asked for (--health-path, or the
                // interactive health prompt) must not be silently discarded:
                // explicit intent overrides the policy default.
                if policy.http_checks || assertion.user_requested {
                    resources.push(GossResource::Http {
                        url: url.clone(),
                        status: *status,
                        provenance: assertion.provenance.clone(),
                        confidence: assertion.confidence,
                    });
                }
            }

            AssertionKind::PackageInstalled {
                package,
                manager,
                version_cmd,
            } => {
                // Primary assertion: package-manager-native check (works for any package)
                let check_cmd = match manager {
                    PackageManager::Apt => format!("dpkg -s {}", sanitize_shell_arg(package)),
                    PackageManager::Apk => format!("apk info -e {}", sanitize_shell_arg(package)),
                    PackageManager::Pip => format!("pip show {}", sanitize_shell_arg(package)),
                    PackageManager::Npm => format!("npm list -g {}", sanitize_shell_arg(package)),
                    PackageManager::Composer => {
                        format!("composer show {}", sanitize_shell_arg(package))
                    }
                };
                resources.push(GossResource::Command {
                    name: format!("package-{}", command_to_name(package)),
                    command: check_cmd,
                    exit_status: 0,
                    stdout: Vec::new(),
                    timeout: 10000,
                    provenance: assertion.provenance.clone(),
                    confidence: assertion.confidence,
                });

                // Enrichment: if we know a version command, add it too
                if let Some(vcmd) = version_cmd {
                    resources.push(GossResource::Command {
                        name: command_to_name(vcmd),
                        command: sanitize_command(vcmd),
                        exit_status: 0,
                        stdout: Vec::new(),
                        timeout: 10000,
                        provenance: assertion.provenance.clone(),
                        confidence: assertion.confidence,
                    });
                }
            }

            AssertionKind::HealthcheckPasses { .. } => {
                // Handled in wait file, skip in main
            }
        }
    }

    // Deduplicate resources
    deduplicate_resources(&mut resources);

    resources
}

/// Deduplicate resources by their identity key.
fn deduplicate_resources(resources: &mut Vec<GossResource>) {
    let mut deduped = Vec::new();
    let mut key_to_index = std::collections::HashMap::new();

    for resource in resources.drain(..) {
        let key = resource.identity_key();
        if let Some(idx) = key_to_index.get(&key).copied() {
            merge_resource(&mut deduped[idx], resource);
        } else {
            key_to_index.insert(key, deduped.len());
            deduped.push(resource);
        }
    }

    *resources = deduped;
}

fn merge_resource(existing: &mut GossResource, incoming: GossResource) {
    if let (
        GossResource::File {
            filetype: existing_filetype,
            mode: existing_mode,
            confidence: existing_confidence,
            provenance: existing_provenance,
            ..
        },
        GossResource::File {
            filetype: incoming_filetype,
            mode: incoming_mode,
            confidence: incoming_confidence,
            provenance: incoming_provenance,
            ..
        },
    ) = (existing, incoming)
    {
        if existing_filetype.is_none() {
            *existing_filetype = incoming_filetype;
        }
        if existing_mode.is_none() {
            *existing_mode = incoming_mode;
        }
        if incoming_confidence > *existing_confidence {
            *existing_confidence = incoming_confidence;
        }
        // Credit every distinct source that produced this same-path assertion,
        // so the rendered provenance comment does not attribute merged
        // `filetype`/`mode` fields to only the first-seen instruction.
        if incoming_provenance != *existing_provenance
            && !existing_provenance
                .split("; ")
                .any(|p| p == incoming_provenance)
        {
            existing_provenance.push_str("; ");
            existing_provenance.push_str(&incoming_provenance);
        }
    }
}

/// Convert a command string to a valid YAML key name.
fn command_to_name(command: &str) -> String {
    command
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

/// Sanitize a command string for safe YAML embedding.
fn sanitize_command(command: &str) -> String {
    // Remove potentially dangerous characters but keep the command functional
    command.replace(['\0', '\r'], "").trim().to_string()
}

/// Sanitize a shell argument to prevent injection.
fn sanitize_shell_arg(arg: &str) -> String {
    // Only allow safe characters in shell arguments
    if arg
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

/// A typed goss resource for rendering.
#[derive(Debug, Clone)]
pub enum GossResource {
    File {
        path: String,
        exists: bool,
        filetype: Option<FileType>,
        mode: Option<String>,
        provenance: String,
        confidence: Confidence,
    },
    Port {
        address: String,
        listening: bool,
        provenance: String,
        confidence: Confidence,
    },
    Process {
        name: String,
        running: bool,
        provenance: String,
        confidence: Confidence,
    },
    Command {
        name: String,
        command: String,
        exit_status: i32,
        /// Expected stdout substrings. Empty means no output assertion is
        /// emitted (the `stdout:` key is omitted), which is the common case for
        /// exit-status-only command checks.
        stdout: Vec<String>,
        timeout: i32,
        provenance: String,
        confidence: Confidence,
    },
    Http {
        url: String,
        status: u16,
        provenance: String,
        confidence: Confidence,
    },
}

impl GossResource {
    /// A key for deduplication purposes.
    pub fn identity_key(&self) -> String {
        match self {
            GossResource::File { path, .. } => format!("file:{}", path),
            GossResource::Port { address, .. } => format!("port:{}", address),
            GossResource::Process { name, .. } => format!("process:{}", name),
            GossResource::Command { name, .. } => format!("command:{}", name),
            GossResource::Http { url, .. } => format!("http:{}", url),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PolicyConfig;
    use crate::extractor::extract_contract;
    use crate::parser::parse_dockerfile_content;

    #[test]
    fn test_generate_basic() {
        let content = r#"
FROM node:18
WORKDIR /app
COPY . /app
EXPOSE 3000
CMD ["node", "server.js"]
"#;
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());
        let output = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            None,
            None,
        );

        assert!(!output.goss_yml.is_empty());
        assert!(output.goss_yml.contains("file:"));
        assert!(output.goss_yml.contains("/app"));
    }

    #[test]
    fn test_generate_with_healthcheck() {
        let content = r#"
FROM nginx
EXPOSE 80
HEALTHCHECK --interval=30s --timeout=3s CMD curl -f http://localhost/ || exit 1
"#;
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());
        let output = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            None,
            None,
        );

        assert!(output.goss_wait_yml.is_some());
        let wait = output.goss_wait_yml.unwrap();
        assert!(wait.contains("command:"));
    }

    #[test]
    fn test_generate_no_wait_when_forced() {
        let content = r#"
FROM nginx
EXPOSE 80
"#;
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());
        let output = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            Some(false),
            None,
        );

        assert!(output.goss_wait_yml.is_none());
    }

    #[test]
    fn test_primary_port_narrows_wait_gate_to_named_port() {
        // A Dockerfile exposing two ports yields a readiness gate on both. When
        // the user names one with --primary-port, the gate must narrow to that
        // port so dgoss waits on the service the user cares about.
        let content = "FROM alpine\nEXPOSE 8080\nEXPOSE 9090\n";
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());

        // Baseline: without a primary port, both ports gate.
        let both = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            None,
            None,
        );
        let both_wait = both.goss_wait_yml.expect("a wait file is generated");
        assert!(
            both_wait.contains("tcp:8080"),
            "baseline gates 8080: {both_wait}"
        );
        assert!(
            both_wait.contains("tcp:9090"),
            "baseline gates 9090: {both_wait}"
        );

        // With --primary-port 9090, only 9090 gates.
        let narrowed = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            None,
            Some(9090),
        );
        let wait = narrowed.goss_wait_yml.expect("a wait file is generated");
        assert!(wait.contains("tcp:9090"), "gate must be on 9090: {wait}");
        assert!(
            !wait.contains("tcp:8080"),
            "the non-primary port must not gate: {wait}"
        );
    }

    #[test]
    fn test_primary_port_prefers_tcp_and_is_consistent_across_profiles() {
        // The same port number exposed on tcp and udp: --primary-port names one
        // service port, so the gate must pick the reliable tcp readiness check
        // and drop the udp variant. The resource path (Standard) and the
        // minimal-wait fallback (Minimal) must agree, not disagree by profile.
        let content = "FROM alpine\nEXPOSE 9090/tcp\nEXPOSE 9090/udp\n";
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());

        for profile in [Profile::Standard, Profile::Minimal] {
            let output = generate(
                &contract,
                profile,
                &PolicyConfig::default(),
                None,
                Some(9090),
            );
            let wait = output
                .goss_wait_yml
                .unwrap_or_else(|| panic!("a wait file is generated for {profile:?}"));
            assert!(
                wait.contains("tcp:9090"),
                "{profile:?} must gate on tcp:9090: {wait}"
            );
            assert!(
                !wait.contains("udp:9090"),
                "{profile:?} must not gate on the udp variant: {wait}"
            );
        }
    }

    #[test]
    fn test_primary_port_keeps_healthcheck_while_narrowing_ports() {
        // Narrowing the port gate must never drop non-port readiness signals: a
        // HEALTHCHECK still belongs in the wait file alongside the primary port.
        let content = "FROM alpine\n\
             HEALTHCHECK --interval=30s CMD curl -f http://localhost/ || exit 1\n\
             EXPOSE 8080\nEXPOSE 9090\n";
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());

        let output = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            None,
            Some(9090),
        );
        let wait = output.goss_wait_yml.expect("a wait file is generated");
        assert!(
            wait.contains("command:"),
            "the healthcheck command must survive narrowing: {wait}"
        );
        assert!(wait.contains("tcp:9090"), "the primary port gates: {wait}");
        assert!(
            !wait.contains("tcp:8080"),
            "the non-primary port must not gate: {wait}"
        );
    }

    #[test]
    fn test_primary_port_selects_minimal_wait_gate_port() {
        // Under the minimal profile the Medium-confidence EXPOSE assertions are
        // filtered out, so the gate falls back to a minimal port check. The
        // primary port must drive that fallback too, not the first exposed port.
        let content = "FROM alpine\nEXPOSE 8080\nEXPOSE 9090\n";
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());

        let output = generate(
            &contract,
            Profile::Minimal,
            &PolicyConfig::default(),
            None,
            Some(9090),
        );
        let wait = output
            .goss_wait_yml
            .expect("a minimal wait file is generated");
        assert!(
            wait.contains("tcp:9090"),
            "minimal gate must be on 9090: {wait}"
        );
        assert!(
            !wait.contains("tcp:8080"),
            "the first exposed port must not win over the primary: {wait}"
        );
    }

    #[test]
    fn test_primary_port_survives_when_a_process_check_fills_the_wait_file() {
        // Minimal profile filters the Medium-confidence EXPOSE ports out of the
        // wait resources, and a non-shell ENTRYPOINT then supplies a process
        // readiness check — so the wait file is non-empty without any port. An
        // explicit --primary-port must still gate on its port, or readiness
        // could pass before the service listens (regression guard for a Codex
        // review finding on #70).
        let content = "FROM alpine\nEXPOSE 8080\nEXPOSE 9090\nENTRYPOINT [\"server\"]\n";
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());

        let output = generate(
            &contract,
            Profile::Minimal,
            &PolicyConfig::default(),
            None,
            Some(9090),
        );
        let wait = output.goss_wait_yml.expect("a wait file is generated");
        assert!(
            wait.contains("process:") && wait.contains("server"),
            "the process readiness check is still present: {wait}"
        );
        assert!(
            wait.contains("tcp:9090"),
            "the explicit primary port must gate even when a process check exists: {wait}"
        );
        assert!(
            !wait.contains("tcp:8080"),
            "the non-primary port must not gate: {wait}"
        );
    }

    #[test]
    fn test_primary_port_gate_bypasses_disabled_ports_policy() {
        // An explicit --primary-port is user intent and overrides a policy that
        // disables port assertions, just as --health-path overrides http_checks.
        let content = "FROM alpine\nEXPOSE 9090\n";
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());
        let policy = PolicyConfig {
            assert_ports: crate::config::AssertionPolicy::Off,
            ..PolicyConfig::default()
        };

        let output = generate(&contract, Profile::Standard, &policy, None, Some(9090));
        let wait = output
            .goss_wait_yml
            .expect("an explicit primary port still produces a gate");
        assert!(
            wait.contains("tcp:9090"),
            "the explicit primary port gates despite assert_ports=false: {wait}"
        );
    }

    #[test]
    fn test_primary_port_overrides_a_different_exposed_port() {
        // An explicit --primary-port is authoritative: even when it names a port
        // the Dockerfile does not EXPOSE, the readiness gate must wait on that
        // port (tcp by default) rather than the exposed one. Honoring explicit
        // input is the whole point of the flag.
        let content = "FROM alpine\nEXPOSE 8080\n";
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());

        let output = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            None,
            Some(9090),
        );
        let wait = output.goss_wait_yml.expect("a wait file is generated");
        assert!(
            wait.contains("tcp:9090"),
            "the explicit primary port must gate: {wait}"
        );
        assert!(
            !wait.contains("tcp:8080"),
            "the non-primary exposed port must not gate: {wait}"
        );
    }

    #[test]
    fn test_primary_port_forces_a_gate_with_no_other_signal() {
        // With no HEALTHCHECK, no EXPOSE, and no wait assertions, an explicit
        // --primary-port must still produce a readiness gate (tcp) — otherwise
        // the flag is silently a no-op, the exact failure #21 targets.
        let content = "FROM alpine\nCMD [\"/app/server\"]\n";
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());

        let output = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            None,
            Some(9090),
        );
        let wait = output
            .goss_wait_yml
            .expect("an explicit primary port forces a readiness gate");
        assert!(
            wait.contains("tcp:9090"),
            "the explicit primary port gates even without an EXPOSE: {wait}"
        );
    }

    #[test]
    fn test_no_wait_suppresses_even_an_explicit_primary_port() {
        // --no-wait (force_wait = Some(false)) is itself explicit intent and must
        // win over --primary-port: no readiness gate is generated at all.
        let content = "FROM alpine\nEXPOSE 9090\n";
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());

        let output = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            Some(false),
            Some(9090),
        );
        assert!(
            output.goss_wait_yml.is_none(),
            "--no-wait must suppress the gate despite --primary-port: {:?}",
            output.goss_wait_yml
        );
    }

    #[test]
    fn test_primary_port_fallback_honors_disabled_process_policy() {
        // Forcing a wait file via --primary-port must not smuggle in an
        // entrypoint-derived process check when assert_process is off; only the
        // requested port bypasses its policy.
        let content = "FROM alpine\nENTRYPOINT [\"server\"]\n";
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());
        let policy = PolicyConfig {
            assert_process: crate::config::AssertionPolicy::Off,
            ..PolicyConfig::default()
        };

        let output = generate(&contract, Profile::Standard, &policy, None, Some(9090));
        let wait = output
            .goss_wait_yml
            .expect("an explicit primary port forces a gate");
        assert!(wait.contains("tcp:9090"), "the primary port gates: {wait}");
        assert!(
            !wait.contains("process:"),
            "a disabled process policy must suppress the entrypoint fallback: {wait}"
        );
    }

    #[test]
    fn test_primary_port_fallback_omits_a_dropped_process() {
        // Mimic the interactive "reject process" override (it removes the
        // ProcessRunning assertion): forcing a wait file via --primary-port must
        // not resurrect the entrypoint process the user declined.
        let content = "FROM alpine\nENTRYPOINT [\"server\"]\n";
        let df = parse_dockerfile_content(content).unwrap();
        let mut contract = extract_contract(&df, None, &[], &PolicyConfig::default());
        contract
            .assertions
            .retain(|a| !matches!(a.kind, AssertionKind::ProcessRunning { .. }));

        let output = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            None,
            Some(9090),
        );
        let wait = output
            .goss_wait_yml
            .expect("an explicit primary port forces a gate");
        assert!(wait.contains("tcp:9090"), "the primary port gates: {wait}");
        assert!(
            !wait.contains("process:"),
            "a dropped process must not reappear in the wait gate: {wait}"
        );
    }

    #[test]
    fn test_command_to_name() {
        assert_eq!(command_to_name("nginx -v"), "nginx--v");
        assert_eq!(command_to_name("node --version"), "node---version");
    }

    #[test]
    fn test_sanitize_shell_arg() {
        assert_eq!(sanitize_shell_arg("myuser"), "myuser");
        assert_eq!(sanitize_shell_arg("user name"), "'user name'");
    }

    #[test]
    fn test_confidence_skips_are_notes_not_warnings() {
        // Package installs are Confidence::Low; under `standard` (Medium cutoff)
        // they are filtered. That filtering is routine and must land in `notes`,
        // never in `warnings` (which drive exit code 2).
        let content = r#"
FROM debian:12
EXPOSE 8080
CMD ["nginx", "-g", "daemon off;"]
RUN apt-get install -y nginx curl git
"#;
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());
        let output = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            None,
            None,
        );

        assert!(
            !output.notes.is_empty(),
            "confidence-filtered assertions should produce notes"
        );
        assert!(
            output
                .notes
                .iter()
                .any(|n| n.contains("confidence too low")),
            "notes should describe the confidence skip"
        );
        assert!(
            output.warnings.is_empty(),
            "routine confidence filtering must not populate warnings, got: {:?}",
            output.warnings
        );
    }

    #[test]
    fn test_empty_contract_no_signals_warns() {
        // No EXPOSE/CMD/ENTRYPOINT/HEALTHCHECK: nothing to assert. This is the
        // silent-wrong-output case and must surface as a warning (exit 2), with
        // a message naming the absent signals.
        let content = "FROM alpine:3.19\nRUN echo hello\n";
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());
        let output = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            None,
            None,
        );

        assert_eq!(output.warnings.len(), 1, "expected one anomaly warning");
        let w = &output.warnings[0];
        assert!(w.contains("no assertions"), "warning: {w}");
        assert!(
            w.contains("EXPOSE") && w.contains("HEALTHCHECK"),
            "warning should name the absent signals: {w}"
        );
    }

    #[test]
    fn test_empty_contract_with_filtered_signals_warns_differently() {
        // Signals exist but every candidate was filtered by confidence. The
        // diagnostic should point at the profile cutoff rather than claim no
        // signals were found.
        let content = "FROM alpine:3.19\nRUN apk add --no-cache curl\n";
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());
        // Minimal profile => High cutoff => the Low-confidence package is filtered.
        let output = generate(
            &contract,
            Profile::Minimal,
            &PolicyConfig::default(),
            None,
            None,
        );

        assert_eq!(output.warnings.len(), 1, "expected one anomaly warning");
        let w = &output.warnings[0];
        assert!(
            w.contains("confidence cutoff"),
            "warning should reference the profile cutoff: {w}"
        );
    }

    #[test]
    fn test_wait_only_contract_is_not_an_anomaly() {
        // A port-only Dockerfile produces an empty goss.yml but a valid
        // goss_wait.yml (the port routes to the readiness gate). That is not
        // "nothing to assert" and must not warn.
        let content = "FROM nginx\nEXPOSE 80\n";
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());
        let output = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            None,
            None,
        );

        assert!(
            output.goss_wait_yml.is_some(),
            "a port signal should produce a readiness gate"
        );
        assert!(
            output.warnings.is_empty(),
            "a populated wait file means the run is not empty: {:?}",
            output.warnings
        );
    }

    #[test]
    fn test_healthcheck_only_contract_is_not_an_anomaly() {
        // A healthcheck-only Dockerfile routes its assertion to the wait file;
        // the empty main must not be flagged as an anomaly.
        let content =
            "FROM alpine\nHEALTHCHECK --interval=30s CMD curl -f http://localhost/ || exit 1\n";
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());
        let output = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            None,
            None,
        );

        assert!(output.goss_wait_yml.is_some());
        assert!(
            output.warnings.is_empty(),
            "a healthcheck readiness gate means the run is not empty: {:?}",
            output.warnings
        );
    }

    #[test]
    fn test_policy_emptied_output_warns_without_claiming_confidence_only() {
        // A High-confidence HttpStatus assertion dropped purely by policy
        // (http_checks defaults off), with no wait gate, empties the whole run.
        // It must warn, and the message must not mislead by blaming confidence
        // alone — it should mention policy too. Note this models an *inferred*
        // HTTP check (not user_requested); an explicit --health-path assertion
        // is marked user_requested and would bypass the gate instead.
        let mut contract = RuntimeContract {
            base_image: "nginx".to_string(),
            ..Default::default()
        };
        contract.assertions.push(ContractAssertion::new(
            AssertionKind::HttpStatus {
                url: "http://127.0.0.1:8080/healthz".to_string(),
                status: 200,
            },
            "inferred: service health probe",
            0,
            Confidence::High,
        ));
        // Default policy has http_checks = false, so the assertion is dropped.
        let output = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            Some(false),
            None,
        );

        assert_eq!(output.warnings.len(), 1, "policy-emptied run should warn");
        let w = &output.warnings[0];
        assert!(
            w.contains("policy"),
            "message must acknowledge the policy cause, not only confidence: {w}"
        );
    }

    #[test]
    fn test_user_requested_http_check_overrides_default_policy() {
        // A user who passes --health-path (or answers the interactive health
        // prompt) explicitly asked for the HTTP check. Even though the default
        // policy has http_checks = false, the assertion must appear in the
        // output rather than being silently dropped.
        let mut contract = RuntimeContract {
            base_image: "nginx".to_string(),
            ..Default::default()
        };
        contract.assertions.push(
            ContractAssertion::new(
                AssertionKind::HttpStatus {
                    url: "http://127.0.0.1:80/healthz".to_string(),
                    status: 200,
                },
                "CLI: --health-path flag",
                0,
                Confidence::High,
            )
            .user_requested(),
        );

        let output = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            Some(false),
            None,
        );

        assert!(
            output.goss_yml.contains("http"),
            "user-requested http check must survive the default policy gate: {}",
            output.goss_yml
        );
        assert!(
            output.goss_yml.contains("/healthz"),
            "the health path must be rendered: {}",
            output.goss_yml
        );
        assert!(
            output.warnings.is_empty(),
            "a rendered http check means the run is not empty: {:?}",
            output.warnings
        );
    }

    #[test]
    fn test_nonempty_contract_has_no_anomaly_warning() {
        let content = r#"
FROM nginx
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
"#;
        let df = parse_dockerfile_content(content).unwrap();
        let contract = extract_contract(&df, None, &[], &PolicyConfig::default());
        let output = generate(
            &contract,
            Profile::Standard,
            &PolicyConfig::default(),
            None,
            None,
        );

        assert!(
            output.warnings.is_empty(),
            "a contract with real assertions must not warn: {:?}",
            output.warnings
        );
    }

    #[test]
    fn test_deduplicate_file_resources_prefers_mode_and_filetype() {
        let mut resources = vec![
            GossResource::File {
                path: "/docker-entrypoint.sh".to_string(),
                exists: true,
                filetype: None,
                mode: None,
                provenance: "COPY /docker-entrypoint.sh".to_string(),
                confidence: Confidence::Medium,
            },
            GossResource::File {
                path: "/docker-entrypoint.sh".to_string(),
                exists: true,
                filetype: Some(FileType::File),
                mode: Some("0755".to_string()),
                provenance: "COPY /docker-entrypoint.sh (entrypoint script pattern)".to_string(),
                confidence: Confidence::High,
            },
        ];

        deduplicate_resources(&mut resources);
        assert_eq!(resources.len(), 1);
        assert!(matches!(
            &resources[0],
            GossResource::File {
                filetype: Some(ft),
                mode: Some(mode),
                confidence: Confidence::High,
                ..
            } if *ft == FileType::File && mode == "0755"
        ));
        // The merged assertion must credit both contributing sources, not only
        // the first-seen COPY, since the filetype/mode came from the second.
        let GossResource::File { provenance, .. } = &resources[0] else {
            panic!("expected a File resource");
        };
        assert!(
            provenance.contains("COPY /docker-entrypoint.sh")
                && provenance.contains("entrypoint script pattern"),
            "merged provenance should credit both sources, got: {provenance}"
        );
    }
}
