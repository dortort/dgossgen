use anyhow::Result;
use console::style;
use dialoguer::{Confirm, Input, Select};

use crate::extractor::{AssertionKind, RuntimeContract};
use crate::generator::GeneratorOutput;
use crate::Confidence;

/// Interactive session state.
pub struct InteractiveSession {
    pub primary_port: Option<u16>,
    pub health_path: Option<String>,
    pub health_status: Option<u16>,
    pub confirm_process: bool,
    pub volume_mounts: Vec<String>,
}

/// Run interactive Q&A to refine the contract and generation.
///
/// `primary_port_provided` / `health_path_provided` report whether the user
/// already supplied the corresponding value on the CLI (`--primary-port` /
/// `--health-path`). When set, the matching prompt is skipped: an explicit flag
/// is authoritative and takes precedence over any answer, so asking a question
/// whose answer would then be discarded only misleads the user.
pub fn run_interactive(
    contract: &RuntimeContract,
    primary_port_provided: bool,
    health_path_provided: bool,
) -> Result<InteractiveSession> {
    println!();
    println!(
        "{}",
        style("=== dgossgen interactive mode ===").bold().cyan()
    );
    println!();

    // Show inferred contract summary
    print_contract_summary(contract);

    println!();
    println!("{}", style("Let's refine the test configuration:").bold());
    println!();

    let mut session = InteractiveSession {
        primary_port: None,
        health_path: None,
        health_status: None,
        confirm_process: true,
        volume_mounts: Vec::new(),
    };

    // Q1: Primary port selection (if multiple). Skipped when --primary-port was
    // given, since that flag overrides any selection here.
    if contract.exposed_ports.len() > 1 && !primary_port_provided {
        let port_names: Vec<String> = contract
            .exposed_ports
            .iter()
            .map(|p| format!("{}/{}", p.port, p.protocol))
            .collect();

        let selection = Select::new()
            .with_prompt("Which port is the primary service port?")
            .items(&port_names)
            .default(0)
            .interact()?;

        session.primary_port = Some(contract.exposed_ports[selection].port);
    } else if contract.exposed_ports.len() == 1 {
        session.primary_port = Some(contract.exposed_ports[0].port);
    }

    // Q2: Health endpoint. Skipped when --health-path was given, since the flag
    // is authoritative and its answer would override anything typed here.
    if contract.healthcheck.is_none() && !health_path_provided {
        let has_health = Confirm::new()
            .with_prompt("Does the service have a health endpoint?")
            .default(false)
            .interact()?;

        if has_health {
            let path: String = Input::new()
                .with_prompt("Health endpoint path")
                .default("/healthz".to_string())
                .interact_text()?;

            let status: String = Input::new()
                .with_prompt("Expected HTTP status code")
                .default("200".to_string())
                .interact_text()?;

            session.health_path = Some(path);
            session.health_status = status.parse().ok();
        }
    }

    // Q3: Process assertion
    let process_names: Vec<String> = contract
        .assertions
        .iter()
        .filter_map(|a| match &a.kind {
            AssertionKind::ProcessRunning { name } => Some(name.clone()),
            _ => None,
        })
        .collect();

    if !process_names.is_empty() {
        let confirm = Confirm::new()
            .with_prompt(format!(
                "Assert process is running: {}?",
                process_names.join(", ")
            ))
            .default(true)
            .interact()?;

        session.confirm_process = confirm;
    }

    // Q4: Volume mounts
    if !contract.volumes.is_empty() {
        println!("\n{}", style("Declared volumes:").dim());
        for vol in &contract.volumes {
            println!("  - {}", vol);
        }

        let needs_mounts = Confirm::new()
            .with_prompt("Do any volumes require test mounts (to avoid false failures)?")
            .default(false)
            .interact()?;

        if needs_mounts {
            for vol in &contract.volumes {
                let mount = Confirm::new()
                    .with_prompt(format!("Mount {}?", vol))
                    .default(false)
                    .interact()?;

                if mount {
                    session.volume_mounts.push(vol.clone());
                }
            }
        }
    }

    Ok(session)
}

/// Apply the answers from an interactive [`InteractiveSession`] to the contract.
///
/// This is the testable core of the interactive `init` flow, extracted from the
/// binary crate so it can be unit-tested without driving dialoguer prompts:
///
/// - If the user declined the process assertion, every `ProcessRunning`
///   assertion is dropped.
/// - A health endpoint is injected when one is known. An explicit
///   `--health-path` flag (`health_flag`, carrying the path and its
///   `--health-status`) is authoritative and wins over the session's own
///   answer. Either way the assertion is built by the shared
///   [`crate::extractor::push_health_assertion`], so the health port is chosen
///   by exactly the same default chain as the non-interactive path.
///
/// `primary_port_flag` is the `--primary-port` override; it takes precedence
/// over the interactively selected port. When neither is set, the shared port
/// chain (first `EXPOSE` → probe-discovered → 80) applies.
pub fn apply_session(
    contract: &mut RuntimeContract,
    session: &InteractiveSession,
    health_flag: Option<(&str, u16)>,
    primary_port_flag: Option<u16>,
) {
    if !session.confirm_process {
        contract
            .assertions
            .retain(|a| !matches!(a.kind, AssertionKind::ProcessRunning { .. }));
    }

    // An explicit --primary-port wins over the interactively selected port;
    // push_health_assertion then applies the shared EXPOSE -> discovered -> 80
    // chain. On today's interactive path those latter fallbacks are inert — and
    // so this matches the old `…unwrap_or(80)` exactly — because run_interactive
    // fills session.primary_port from the exposed ports whenever any exist, and
    // `init` never probes (so no bare PortListening without a matching EXPOSE).
    // Routing through the shared helper is deliberate: if `init` ever gains a
    // probe step, the health port should follow the same chain as `probe`.
    let port_override = primary_port_flag.or(session.primary_port);

    if let Some((path, status)) = health_flag {
        crate::extractor::push_health_assertion(
            contract,
            port_override,
            path,
            status,
            "CLI: --health-path flag",
        );
    } else if let Some(path) = &session.health_path {
        crate::extractor::push_health_assertion(
            contract,
            port_override,
            path,
            session.health_status.unwrap_or(200),
            "interactive: user-provided health endpoint",
        );
    }
}

/// Preview generated output and offer accept/edit/regenerate.
pub fn preview_and_confirm(output: &GeneratorOutput) -> Result<UserAction> {
    println!();
    println!("{}", style("=== Generated goss.yml ===").bold().green());
    println!("{}", output.goss_yml);

    if let Some(wait) = &output.goss_wait_yml {
        println!(
            "{}",
            style("=== Generated goss_wait.yml ===").bold().green()
        );
        println!("{}", wait);
    }

    if !output.warnings.is_empty() {
        println!("\n{}", style("Warnings:").bold().yellow());
        for w in &output.warnings {
            println!("  - {}", w);
        }
    }

    if !output.notes.is_empty() {
        println!("\n{}", style("Notes:").bold().cyan());
        for n in &output.notes {
            println!("  - {}", n);
        }
    }

    println!();

    let actions = vec![
        "Accept",
        "Edit in $EDITOR",
        "Regenerate (different strictness)",
    ];
    let selection = Select::new()
        .with_prompt("What would you like to do?")
        .items(&actions)
        .default(0)
        .interact()?;

    match selection {
        0 => Ok(UserAction::Accept),
        1 => Ok(UserAction::Edit),
        2 => Ok(UserAction::Regenerate),
        _ => Ok(UserAction::Accept),
    }
}

/// Actions available after previewing output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserAction {
    Accept,
    Edit,
    Regenerate,
}

/// Print a summary of the inferred contract.
fn print_contract_summary(contract: &RuntimeContract) {
    println!("{} {}", style("Base image:").dim(), contract.base_image);

    if let Some(workdir) = &contract.workdir {
        println!("{} {}", style("Working dir:").dim(), workdir);
    }

    if let Some(user) = &contract.user {
        println!("{} {}", style("User:").dim(), user);
    }

    if !contract.exposed_ports.is_empty() {
        let ports: Vec<String> = contract
            .exposed_ports
            .iter()
            .map(|p| format!("{}/{}", p.port, p.protocol))
            .collect();
        println!("{} {}", style("Exposed ports:").dim(), ports.join(", "));
    }

    if let Some(ep) = &contract.entrypoint {
        println!("{} {}", style("Entrypoint:").dim(), ep.to_string_lossy());
    }

    if let Some(cmd) = &contract.cmd {
        println!("{} {}", style("CMD:").dim(), cmd.to_string_lossy());
    }

    if contract.healthcheck.is_some() {
        println!(
            "{} {}",
            style("Healthcheck:").dim(),
            style("present").green()
        );
    }

    if !contract.volumes.is_empty() {
        println!(
            "{} {}",
            style("Volumes:").dim(),
            contract.volumes.join(", ")
        );
    }

    let assertion_count = contract.assertions.len();
    let high_confidence = contract
        .assertions
        .iter()
        .filter(|a| a.confidence >= Confidence::High)
        .count();
    println!(
        "{} {} ({} high confidence)",
        style("Assertions:").dim(),
        assertion_count,
        high_confidence
    );
}

/// Open a file in the user's preferred editor.
pub fn open_in_editor(path: &str) -> Result<()> {
    let editor = std::env::var("EDITOR").unwrap_or_else(|_| "vi".to_string());
    let status = std::process::Command::new(&editor)
        .arg(path)
        .status()
        .map_err(|e| anyhow::anyhow!("failed to open editor '{}': {}", editor, e))?;
    if !status.success() {
        return Err(anyhow::anyhow!(
            "editor '{}' exited with status {}",
            editor,
            status
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extractor::ContractAssertion;
    use crate::parser::PortSpec;
    use crate::Protocol;

    fn session() -> InteractiveSession {
        InteractiveSession {
            primary_port: None,
            health_path: None,
            health_status: None,
            confirm_process: true,
            volume_mounts: Vec::new(),
        }
    }

    fn with_process(name: &str) -> RuntimeContract {
        let mut contract = RuntimeContract::default();
        contract.assertions.push(ContractAssertion::new(
            AssertionKind::ProcessRunning {
                name: name.to_string(),
            },
            "test",
            0,
            Confidence::Medium,
        ));
        contract
    }

    fn health(contract: &RuntimeContract) -> Option<(String, u16, String)> {
        contract.assertions.iter().find_map(|a| match &a.kind {
            AssertionKind::HttpStatus { url, status } => {
                Some((url.clone(), *status, a.provenance.clone()))
            }
            _ => None,
        })
    }

    #[test]
    fn test_apply_session_drops_process_when_declined() {
        let mut contract = with_process("nginx");
        let s = InteractiveSession {
            confirm_process: false,
            ..session()
        };
        apply_session(&mut contract, &s, None, None);
        assert!(
            !contract
                .assertions
                .iter()
                .any(|a| matches!(a.kind, AssertionKind::ProcessRunning { .. })),
            "declining the process prompt must drop ProcessRunning assertions"
        );
    }

    #[test]
    fn test_apply_session_keeps_process_when_confirmed() {
        let mut contract = with_process("nginx");
        apply_session(&mut contract, &session(), None, None);
        assert!(
            contract
                .assertions
                .iter()
                .any(|a| matches!(a.kind, AssertionKind::ProcessRunning { .. })),
            "confirming the process prompt must keep ProcessRunning assertions"
        );
    }

    #[test]
    fn test_apply_session_adds_no_health_without_a_source() {
        let mut contract = RuntimeContract::default();
        apply_session(&mut contract, &session(), None, None);
        assert!(
            health(&contract).is_none(),
            "no flag and no session answer means no HttpStatus assertion"
        );
    }

    #[test]
    fn test_apply_session_injects_session_health_with_default_status() {
        // No flag: the session answer drives the endpoint, and a missing status
        // defaults to 200. The session's selected port is used.
        let mut contract = RuntimeContract::default();
        let s = InteractiveSession {
            primary_port: Some(3000),
            health_path: Some("/healthz".to_string()),
            health_status: None,
            ..session()
        };
        apply_session(&mut contract, &s, None, None);
        let (url, status, provenance) = health(&contract).expect("health assertion expected");
        assert_eq!(url, "http://127.0.0.1:3000/healthz");
        assert_eq!(status, 200);
        assert_eq!(provenance, "interactive: user-provided health endpoint");
    }

    #[test]
    fn test_apply_session_health_flag_wins_over_session_answer() {
        // The --health-path flag is authoritative: its path, status, and
        // provenance override any session answer.
        let mut contract = RuntimeContract::default();
        let s = InteractiveSession {
            primary_port: Some(3000),
            health_path: Some("/from-session".to_string()),
            health_status: Some(500),
            ..session()
        };
        apply_session(&mut contract, &s, Some(("/from-flag", 204)), None);
        let (url, status, provenance) = health(&contract).expect("health assertion expected");
        assert_eq!(url, "http://127.0.0.1:3000/from-flag");
        assert_eq!(status, 204);
        assert_eq!(provenance, "CLI: --health-path flag");
        // Only one health assertion is added (the flag, not also the session).
        let count = contract
            .assertions
            .iter()
            .filter(|a| matches!(a.kind, AssertionKind::HttpStatus { .. }))
            .count();
        assert_eq!(count, 1);
    }

    #[test]
    fn test_apply_session_primary_port_flag_overrides_session_port() {
        // --primary-port beats the interactively selected port.
        let mut contract = RuntimeContract::default();
        let s = InteractiveSession {
            primary_port: Some(3000),
            health_path: Some("/healthz".to_string()),
            ..session()
        };
        apply_session(&mut contract, &s, None, Some(9090));
        let (url, _, _) = health(&contract).expect("health assertion expected");
        assert_eq!(url, "http://127.0.0.1:9090/healthz");
    }

    #[test]
    fn test_apply_session_health_falls_back_to_exposed_port() {
        // Pins the standalone contract of the shared port chain: with no port
        // override but an EXPOSE present, the chain targets the exposed port
        // rather than 80. (The live interactive flow never reaches this branch —
        // run_interactive prefills session.primary_port from exposed ports — but
        // the fallback must hold for any caller, e.g. a future probing `init`.)
        let mut contract = RuntimeContract {
            exposed_ports: vec![PortSpec {
                port: 8080,
                protocol: Protocol::Tcp,
            }],
            ..Default::default()
        };
        let s = InteractiveSession {
            health_path: Some("/healthz".to_string()),
            ..session()
        };
        apply_session(&mut contract, &s, None, None);
        let (url, _, _) = health(&contract).expect("health assertion expected");
        assert_eq!(url, "http://127.0.0.1:8080/healthz");
    }
}
