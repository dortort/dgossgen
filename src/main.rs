use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use console::style;

use dgossgen::cli::{explain, lint, output};
use dgossgen::config::PolicyConfig;
use dgossgen::extractor::{self, AssertionKind};
use dgossgen::generator;
use dgossgen::interactive;
use dgossgen::parser;
use dgossgen::probe::{self, ContainerRuntime, ProbeConfig};
use dgossgen::{Confidence, Profile};

#[derive(Parser)]
#[command(
    name = "dgossgen",
    about = "Generate dgoss-ready test suites from Dockerfiles",
    version,
    long_about = "dgossgen ingests a Dockerfile and outputs a dgoss-ready test suite (goss.yml + optional goss_wait.yml).\n\nIt supports both non-interactive (CI-friendly) and interactive (developer-friendly) modes."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate goss.yml (+ optional goss_wait.yml) from static analysis only
    Init {
        #[command(flatten)]
        common: CommonArgs,

        /// Run in interactive mode (guided Q&A + preview)
        #[arg(short, long)]
        interactive: bool,
    },

    /// Build and run container to collect evidence, then generate test files
    Probe {
        #[command(flatten)]
        common: CommonArgs,

        /// Container runtime to use
        #[arg(long, default_value = "docker")]
        runtime: String,

        /// Additional docker run arguments (quoted string)
        #[arg(long = "run-arg", num_args = 1)]
        run_args: Vec<String>,

        /// Allow unrestricted run arguments (disables safe-mode allowlist)
        #[arg(long)]
        unsafe_run_arg: bool,

        /// Disable network isolation for probe container
        #[arg(long)]
        allow_network: bool,
    },

    /// Print derivation report explaining each assertion
    Explain {
        #[command(flatten)]
        common: CommonArgs,
    },

    /// Validate existing goss YAML and detect likely flakes
    Lint {
        /// Path to goss.yml to lint
        #[arg(default_value = "goss.yml")]
        file: PathBuf,

        /// Path to goss_wait.yml to lint (optional)
        #[arg(long)]
        wait_file: Option<PathBuf>,

        /// Output format. `human` prints colored diagnostics; `json` prints a
        /// machine-readable array of findings on stdout for CI annotations.
        #[arg(long, value_enum, default_value_t = LintFormat::Human)]
        format: LintFormat,
    },
}

/// Rendering mode for `lint` output.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum LintFormat {
    /// Human-readable, colored diagnostics with remediation guidance.
    Human,
    /// A JSON array of findings on stdout (nothing else), for CI tooling.
    Json,
}

#[derive(Parser)]
struct CommonArgs {
    /// Path to Dockerfile
    #[arg(short = 'f', long = "dockerfile", default_value = "Dockerfile")]
    dockerfile: PathBuf,

    /// Build context directory
    #[arg(short = 'c', long = "context", default_value = ".")]
    context: PathBuf,

    /// Target build stage
    #[arg(long)]
    target: Option<String>,

    /// Build arguments (KEY=VALUE, repeatable)
    #[arg(long = "build-arg", num_args = 1)]
    build_args: Vec<String>,

    /// Output directory for generated files
    #[arg(short = 'o', long = "output-dir", default_value = ".")]
    output_dir: PathBuf,

    /// Generation profile
    #[arg(long, default_value = "standard")]
    profile: String,

    /// Do not generate goss_wait.yml
    #[arg(long)]
    no_wait: bool,

    /// Force generation of goss_wait.yml even without strong signals
    #[arg(long)]
    force_wait: bool,

    /// Treat informational notes (e.g. confidence-filtered assertions) as
    /// warnings, so any note also yields exit code 2
    #[arg(long)]
    strict_warnings: bool,

    /// Override the primary service port. Selects the port the readiness gate
    /// (goss_wait.yml) waits on, and the port used for the health-check URL.
    #[arg(long)]
    primary_port: Option<u16>,

    /// Health check endpoint path (e.g., /healthz)
    #[arg(long)]
    health_path: Option<String>,

    /// Expected HTTP status for health endpoint
    #[arg(long, default_value = "200")]
    health_status: u16,

    /// Force open $EDITOR after generation
    #[arg(long)]
    editor: bool,

    /// Wait retries override
    #[arg(long)]
    wait_retries: Option<u32>,

    /// Wait sleep duration override (e.g., 1s)
    #[arg(long)]
    wait_sleep: Option<String>,

    /// Wait timeout override (e.g., 60s)
    #[arg(long)]
    wait_timeout: Option<String>,
}

fn main() -> ExitCode {
    env_logger::init();

    let cli = Cli::parse();

    match run(cli) {
        Ok(exit_code) => exit_code,
        Err(err) => {
            eprintln!("{} {:#}", style("error:").red().bold(), err);
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Commands::Init {
            common,
            interactive,
        } => cmd_init(common, interactive),
        Commands::Probe {
            common,
            runtime,
            run_args,
            unsafe_run_arg,
            allow_network,
        } => cmd_probe(common, runtime, run_args, unsafe_run_arg, allow_network),
        Commands::Explain { common } => cmd_explain(common),
        Commands::Lint {
            file,
            wait_file,
            format,
        } => cmd_lint(file, wait_file, format),
    }
}

fn parse_build_args(args: &[String]) -> Vec<(String, String)> {
    args.iter()
        .filter_map(|a| {
            a.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
        })
        .collect()
}

fn parse_profile(s: &str) -> Result<Profile> {
    s.parse::<Profile>().map_err(|e| anyhow::anyhow!("{}", e))
}

fn resolve_force_wait(no_wait: bool, force_wait: bool) -> Option<bool> {
    if no_wait {
        Some(false)
    } else if force_wait {
        Some(true)
    } else {
        None
    }
}

type LoadedContract = (
    Profile,
    Vec<(String, String)>,
    PolicyConfig,
    extractor::RuntimeContract,
);

fn load_contract(common: &CommonArgs) -> Result<LoadedContract> {
    let profile = parse_profile(&common.profile)?;
    let build_args = parse_build_args(&common.build_args);
    // A malformed .dgossgen.yml is a hard error, never a silent revert to defaults.
    let policy = PolicyConfig::load_or_default(&common.context)?;
    let dockerfile = parser::parse_dockerfile(&common.dockerfile)
        .with_context(|| format!("parsing {}", common.dockerfile.display()))?;
    let contract =
        extractor::extract_contract(&dockerfile, common.target.as_deref(), &build_args, &policy);
    Ok((profile, build_args, policy, contract))
}

/// Translate a `--health-path` CLI flag into a user-requested `HttpStatus`
/// assertion on the contract. Shared by the non-interactive `init` and `probe`
/// paths so the flag behaves identically in both (the interactive path builds
/// its own assertion from session answers). The assertion is marked
/// `user_requested`, so the generator emits it regardless of the default
/// `http_checks` policy. No-op when `--health-path` was not supplied.
fn apply_cli_health_path(contract: &mut extractor::RuntimeContract, common: &CommonArgs) {
    if let Some(path) = &common.health_path {
        // Port precedence: an explicit --primary-port, else a declared EXPOSE,
        // else a port the probe discovered the container listening on (merged
        // in as a PortListening assertion), else the conventional 80. Consulting
        // the discovered evidence matters for `probe`, where the real service
        // port is often not in EXPOSE — falling straight to 80 would emit an
        // HTTP check against the wrong endpoint.
        let port = common
            .primary_port
            .or_else(|| contract.exposed_ports.first().map(|p| p.port))
            .or_else(|| {
                contract.assertions.iter().find_map(|a| match &a.kind {
                    AssertionKind::PortListening { port, .. } => Some(*port),
                    _ => None,
                })
            })
            .unwrap_or(80);
        contract.assertions.push(
            extractor::ContractAssertion::new(
                AssertionKind::HttpStatus {
                    url: format!("http://127.0.0.1:{}{path}", port),
                    status: common.health_status,
                },
                "CLI: --health-path flag",
                0,
                Confidence::High,
            )
            .user_requested(),
        );
    }
}

/// Write the generated files and report notes/warnings on stderr.
///
/// Exit code 2 is reserved for genuine anomalies (`output.warnings`), such as a
/// contract that produced no assertions. Routine confidence-filter skips are
/// carried as `output.notes` and are purely informational — unless the user
/// opts into `strict_warnings`, which promotes notes to warnings for the exit
/// code. Files are always written before the exit code is decided.
fn emit_output(
    output_dir: &Path,
    output: &generator::GeneratorOutput,
    strict_warnings: bool,
) -> Result<ExitCode> {
    for n in &output.notes {
        eprintln!("{} {}", style("note:").cyan(), n);
    }
    for w in &output.warnings {
        eprintln!("{} {}", style("warning:").yellow(), w);
    }

    output::write_output(output_dir, output)?;

    Ok(warning_exit_code(output, strict_warnings))
}

/// Decide the process exit code from a generator result: 2 for a genuine
/// warning (or, under `strict_warnings`, any informational note), else success.
/// This is the single source of truth shared by the interactive and
/// non-interactive paths so they cannot drift.
fn warning_exit_code(output: &generator::GeneratorOutput, strict_warnings: bool) -> ExitCode {
    let anomalous = !output.warnings.is_empty() || (strict_warnings && !output.notes.is_empty());
    if anomalous {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn cmd_init(common: CommonArgs, interactive: bool) -> Result<ExitCode> {
    let (profile, _build_args, policy, mut contract) = load_contract(&common)?;
    let force_wait = resolve_force_wait(common.no_wait, common.force_wait);

    let exit_code = if interactive {
        let session = interactive::run_interactive(
            &contract,
            common.primary_port.is_some(),
            common.health_path.is_some(),
        )?;

        // Apply session overrides
        if !session.confirm_process {
            contract
                .assertions
                .retain(|a| !matches!(a.kind, AssertionKind::ProcessRunning { .. }));
        }

        // Resolve the health endpoint. A --health-path flag is explicit intent
        // and must win even in interactive mode — otherwise it is silently
        // dropped whenever the health prompt is skipped (e.g. the Dockerfile
        // already declares a HEALTHCHECK, so run_interactive never asks). The
        // interactive answer is the fallback when no flag was given.
        let health = if let Some(path) = &common.health_path {
            Some((
                path.clone(),
                common.health_status,
                "CLI: --health-path flag",
            ))
        } else {
            session.health_path.as_ref().map(|path| {
                (
                    path.clone(),
                    session.health_status.unwrap_or(200),
                    "interactive: user-provided health endpoint",
                )
            })
        };
        if let Some((path, status, provenance)) = health {
            contract.assertions.push(
                extractor::ContractAssertion::new(
                    AssertionKind::HttpStatus {
                        url: format!(
                            "http://127.0.0.1:{}{path}",
                            // An explicit --primary-port wins, matching the
                            // non-interactive path; otherwise use the port the
                            // session selected (or the sole EXPOSE), then 80.
                            common.primary_port.or(session.primary_port).unwrap_or(80)
                        ),
                        status,
                    },
                    provenance,
                    0,
                    Confidence::High,
                )
                .user_requested(),
            );
        }

        // Generate. Only the explicit `--primary-port` flag narrows the
        // readiness gate: its gate is user intent that overrides confidence and
        // the ports policy. `session.primary_port` is an interactive inference
        // (auto-set for a single EXPOSE without a prompt), so it must not be
        // treated as an explicit override here — it still drives the health URL
        // above. This keeps the interactive and non-interactive paths identical.
        let output =
            generator::generate(&contract, profile, &policy, force_wait, common.primary_port);

        // Preview and confirm
        match interactive::preview_and_confirm(&output)? {
            interactive::UserAction::Accept => {}
            interactive::UserAction::Edit => {
                output::write_output(&common.output_dir, &output)?;
                let goss_path = common.output_dir.join("goss.yml");
                interactive::open_in_editor(goss_path.to_str().unwrap_or("goss.yml"))?;
                return Ok(ExitCode::SUCCESS);
            }
            interactive::UserAction::Regenerate => {
                eprintln!("Regeneration with different profiles is available via --profile flag.");
            }
        }

        // The preview already displayed notes and warnings; write the accepted
        // output and let the same exit-code rule as non-interactive mode apply,
        // so --strict-warnings and the empty-contract anomaly are honored here
        // too.
        output::write_output(&common.output_dir, &output)?;
        warning_exit_code(&output, common.strict_warnings)
    } else {
        // Apply CLI overrides for health path
        apply_cli_health_path(&mut contract, &common);

        // Non-interactive generation
        let output =
            generator::generate(&contract, profile, &policy, force_wait, common.primary_port);
        emit_output(&common.output_dir, &output, common.strict_warnings)?
    };

    if common.editor {
        let goss_path = common.output_dir.join("goss.yml");
        interactive::open_in_editor(goss_path.to_str().unwrap_or("goss.yml"))?;
    }

    Ok(exit_code)
}

fn cmd_probe(
    common: CommonArgs,
    runtime: String,
    run_args: Vec<String>,
    unsafe_run_arg: bool,
    allow_network: bool,
) -> Result<ExitCode> {
    // load_contract validates the policy before any side-effecting container work.
    let (profile, build_args, policy, mut contract) = load_contract(&common)?;

    let rt: ContainerRuntime = runtime
        .parse()
        .map_err(|e: String| anyhow::anyhow!("{}", e))?;

    probe::check_runtime(rt)?;

    eprintln!(
        "{} Phase A (static analysis) complete: {} assertions",
        style("[1/2]").bold(),
        contract.assertions.len()
    );

    // Phase B: Dynamic probe
    let probe_config = ProbeConfig {
        runtime: rt,
        dockerfile: common.dockerfile.to_string_lossy().to_string(),
        context: common.context.to_string_lossy().to_string(),
        target: common.target.clone(),
        build_args: build_args.clone(),
        run_args,
        allow_unsafe_run_args: unsafe_run_arg,
        network_isolation: !allow_network,
        policy: policy.clone(),
        ..Default::default()
    };

    eprintln!(
        "{} Running probe (build + run + inspect)...",
        style("[2/2]").bold()
    );

    let evidence = probe::run_probe(&probe_config)?;

    // Surface why any collector came up empty (missing tool, unresponsive
    // container) so a minimal image does not silently report a probe that
    // raised no confidence. These are informational `note:` lines, not
    // `warning:`s: a legitimately minimal image (e.g. distroless, lacking
    // ps/ss/netstat) cannot be probed in-container, which is expected rather
    // than an error, so it must not flip the exit status. Exit code 2 stays
    // reserved for generator warnings (see `emit_output`), matching the README.
    for diag in &evidence.diagnostics {
        eprintln!("{} {}", style("note:").cyan(), diag);
    }

    probe::merge_evidence(&mut contract, &evidence);

    eprintln!("{}", style("Probe complete. Evidence merged.").green());

    // Honor an explicit --health-path here too: probe shares CommonArgs with
    // init, so the flag must produce the same HTTP check rather than being
    // silently dropped after a full build+run.
    apply_cli_health_path(&mut contract, &common);

    // Generate
    let force_wait = resolve_force_wait(common.no_wait, common.force_wait);

    let output = generator::generate(&contract, profile, &policy, force_wait, common.primary_port);
    emit_output(&common.output_dir, &output, common.strict_warnings)
}

fn cmd_explain(common: CommonArgs) -> Result<ExitCode> {
    let (_profile, _build_args, _policy, contract) = load_contract(&common)?;

    println!("{}", style("=== dgossgen explain ===").bold().cyan());
    println!();
    println!("{} {}", style("Base image:").bold(), contract.base_image);
    println!(
        "{} {}",
        style("Total assertions:").bold(),
        contract.assertions.len()
    );
    println!();

    for (i, assertion) in contract.assertions.iter().enumerate() {
        println!("{}", style(format!("--- Assertion #{} ---", i + 1)).bold());
        println!(
            "  {}: {}",
            style("Type").dim(),
            explain::assertion_type_name(&assertion.kind)
        );
        println!("  {}: {}", style("Provenance").dim(), assertion.provenance);
        println!(
            "  {}: line {}",
            style("Source").dim(),
            assertion.source_line
        );
        println!("  {}: {}", style("Confidence").dim(), assertion.confidence);
        println!(
            "  {}: {}",
            style("Description").dim(),
            explain::assertion_description(&assertion.kind)
        );
        println!();
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_lint(file: PathBuf, wait_file: Option<PathBuf>, format: LintFormat) -> Result<ExitCode> {
    // In JSON mode stdout must carry nothing but the findings array, so the
    // decorative header is suppressed (any human-facing chrome would go to
    // stderr).
    if format == LintFormat::Human {
        println!("{}", style("=== dgossgen lint ===").bold().cyan());
    }

    let mut issues: Vec<lint::LintIssue> = Vec::new();

    // Lint main goss.yml
    let content =
        std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;

    lint::lint_goss_content(&content, file.to_str().unwrap_or("goss.yml"), &mut issues);

    // Lint wait file if present
    if let Some(wait_path) = &wait_file {
        // An explicit --wait-file path is a user instruction: a missing file is
        // an error, not a silent skip that would print a false "No issues found."
        let wait_content = std::fs::read_to_string(wait_path)
            .with_context(|| format!("reading {}", wait_path.display()))?;
        lint::lint_goss_content(
            &wait_content,
            wait_path.to_str().unwrap_or("goss_wait.yml"),
            &mut issues,
        );
    } else {
        // Auto-detect goss_wait.yml next to the main file
        let wait_path = file
            .parent()
            .unwrap_or(Path::new("."))
            .join("goss_wait.yml");
        if wait_path.exists() {
            let wait_content = std::fs::read_to_string(&wait_path)?;
            // Label findings with the detected file's full path (as the
            // explicit --wait-file branch does), not the bare basename, so a
            // JSON consumer can locate the source relative to its own cwd.
            lint::lint_goss_content(
                &wait_content,
                wait_path.to_str().unwrap_or("goss_wait.yml"),
                &mut issues,
            );
        }
    }

    match format {
        LintFormat::Json => render_lint_json(&issues),
        LintFormat::Human => render_lint_human(&issues),
    }
}

/// Emit findings as a JSON array on stdout (and nothing else), so CI can turn
/// them into annotations. An empty suite prints `[]`. Exit 2 iff any finding
/// exists, matching human mode.
fn render_lint_json(issues: &[lint::LintIssue]) -> Result<ExitCode> {
    let json = serde_json::to_string_pretty(issues).context("serializing lint findings to JSON")?;
    println!("{}", json);
    Ok(lint_exit_code(issues))
}

/// Emit colored, human-readable diagnostics: each finding names its file and
/// line, then a `fix:` line with the concrete remediation.
fn render_lint_human(issues: &[lint::LintIssue]) -> Result<ExitCode> {
    if issues.is_empty() {
        println!("{}", style("No issues found.").green());
        return Ok(ExitCode::SUCCESS);
    }

    for issue in issues {
        let label = match issue.severity {
            lint::Severity::Error => style(format!("{}:", issue.severity.as_str())).red(),
            lint::Severity::Warning => style(format!("{}:", issue.severity.as_str())).yellow(),
        };
        let location = match issue.line {
            Some(line) => format!("{}:{}", issue.file, line),
            None => issue.file.clone(),
        };
        println!("{} [{}] {}", label, location, issue.message);
        println!("    {} {}", style("fix:").green(), issue.suggestion);
    }
    println!(
        "\n{} issue(s) found.",
        style(issues.len().to_string()).yellow().bold()
    );
    Ok(ExitCode::from(2))
}

/// Exit 2 when any finding exists, else success — the signal CI gates on.
fn lint_exit_code(issues: &[lint::LintIssue]) -> ExitCode {
    if issues.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use dgossgen::extractor::RuntimeContract;
    use dgossgen::Protocol;

    fn common_from(args: &[&str]) -> CommonArgs {
        let mut argv = vec!["dgossgen"];
        argv.extend_from_slice(args);
        CommonArgs::try_parse_from(argv).expect("args should parse")
    }

    #[test]
    fn test_apply_cli_health_path_adds_user_requested_http_assertion() {
        // The shared helper drives both `init` and `probe`, so this covers the
        // flag's behavior in either command: the flag becomes a High-confidence,
        // user_requested HttpStatus that will bypass the default policy gate.
        let common = common_from(&["--health-path", "/healthz", "--primary-port", "9000"]);
        let mut contract = RuntimeContract::default();

        apply_cli_health_path(&mut contract, &common);

        assert_eq!(contract.assertions.len(), 1);
        let a = &contract.assertions[0];
        assert!(
            a.user_requested,
            "an explicit --health-path must be marked user_requested"
        );
        assert_eq!(a.confidence, Confidence::High);
        match &a.kind {
            AssertionKind::HttpStatus { url, status } => {
                assert_eq!(url, "http://127.0.0.1:9000/healthz");
                assert_eq!(*status, 200);
            }
            other => panic!("expected HttpStatus, got {other:?}"),
        }
    }

    #[test]
    fn test_apply_cli_health_path_defaults_port_to_80() {
        // No --primary-port and no exposed ports: the conventional port 80.
        let common = common_from(&["--health-path", "/ready", "--health-status", "204"]);
        let mut contract = RuntimeContract::default();

        apply_cli_health_path(&mut contract, &common);

        match &contract.assertions[0].kind {
            AssertionKind::HttpStatus { url, status } => {
                assert_eq!(url, "http://127.0.0.1:80/ready");
                assert_eq!(*status, 204);
            }
            other => panic!("expected HttpStatus, got {other:?}"),
        }
    }

    #[test]
    fn test_apply_cli_health_path_uses_discovered_port_over_default() {
        // Probe scenario: no --primary-port and no EXPOSE, but the probe merged
        // in a discovered listening port as a PortListening assertion. The
        // health URL must target that port, not fall back to 80.
        let common = common_from(&["--health-path", "/healthz"]);
        let mut contract = RuntimeContract::default();
        contract.assertions.push(extractor::ContractAssertion::new(
            AssertionKind::PortListening {
                protocol: Protocol::Tcp,
                port: 8080,
            },
            "probe: discovered listening port",
            0,
            Confidence::High,
        ));

        apply_cli_health_path(&mut contract, &common);

        let http = contract
            .assertions
            .iter()
            .find_map(|a| match &a.kind {
                AssertionKind::HttpStatus { url, .. } => Some(url.clone()),
                _ => None,
            })
            .expect("an HttpStatus assertion should be added");
        assert_eq!(http, "http://127.0.0.1:8080/healthz");
    }

    #[test]
    fn test_apply_cli_health_path_prefers_primary_port_over_discovered() {
        // An explicit --primary-port always wins over a discovered port.
        let common = common_from(&["--health-path", "/healthz", "--primary-port", "9000"]);
        let mut contract = RuntimeContract::default();
        contract.assertions.push(extractor::ContractAssertion::new(
            AssertionKind::PortListening {
                protocol: Protocol::Tcp,
                port: 8080,
            },
            "probe: discovered listening port",
            0,
            Confidence::High,
        ));

        apply_cli_health_path(&mut contract, &common);

        let http = contract
            .assertions
            .iter()
            .find_map(|a| match &a.kind {
                AssertionKind::HttpStatus { url, .. } => Some(url.clone()),
                _ => None,
            })
            .expect("an HttpStatus assertion should be added");
        assert_eq!(http, "http://127.0.0.1:9000/healthz");
    }

    #[test]
    fn test_apply_cli_health_path_is_noop_without_flag() {
        let common = common_from(&[]);
        let mut contract = RuntimeContract::default();

        apply_cli_health_path(&mut contract, &common);

        assert!(
            contract.assertions.is_empty(),
            "no --health-path means no assertion is added"
        );
    }
}
