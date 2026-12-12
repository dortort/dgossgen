use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::config::{PolicyConfig, REDACTED_PLACEHOLDER};
use crate::extractor::{AssertionKind, ContractAssertion, RuntimeContract};
use crate::{Confidence, Protocol};

/// Runtime to use for container operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerRuntime {
    Docker,
    Podman,
}

impl std::fmt::Display for ContainerRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContainerRuntime::Docker => write!(f, "docker"),
            ContainerRuntime::Podman => write!(f, "podman"),
        }
    }
}

impl std::str::FromStr for ContainerRuntime {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "docker" => Ok(ContainerRuntime::Docker),
            "podman" => Ok(ContainerRuntime::Podman),
            _ => Err(format!("unknown runtime: {s} (expected docker or podman)")),
        }
    }
}

/// Configuration for the probe pipeline.
#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub runtime: ContainerRuntime,
    pub dockerfile: String,
    pub context: String,
    pub target: Option<String>,
    pub build_args: Vec<(String, String)>,
    pub run_args: Vec<String>,
    pub allow_unsafe_run_args: bool,
    pub timeout: Duration,
    pub network_isolation: bool,
    /// Policy governing secret redaction of collected environment variables.
    pub policy: PolicyConfig,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            runtime: ContainerRuntime::Docker,
            dockerfile: "Dockerfile".to_string(),
            context: ".".to_string(),
            target: None,
            build_args: Vec::new(),
            run_args: Vec::new(),
            allow_unsafe_run_args: false,
            timeout: Duration::from_secs(60),
            network_isolation: true,
            policy: PolicyConfig::default(),
        }
    }
}

/// Evidence collected from a running container.
#[derive(Debug, Clone, Default)]
pub struct ProbeEvidence {
    /// Ports that are actually listening
    pub listening_ports: Vec<(u16, String)>,
    /// Running processes
    pub running_processes: Vec<String>,
    /// Files that exist
    pub existing_files: Vec<String>,
    /// User info
    pub user: Option<String>,
    pub uid: Option<u32>,
    /// Container env pairs; values of keys matching `secret_patterns` are `***REDACTED***`.
    pub env_vars: Vec<(String, String)>,
    /// Image inspect data
    pub image_config: Option<serde_json::Value>,
    /// Human-readable notes about collectors that could not gather evidence
    /// (the tool was missing, or the container was unresponsive). Surfaced to
    /// the user so a minimal image that silently yields no evidence explains
    /// why confidence was not raised, instead of reporting a false success.
    pub diagnostics: Vec<String>,
}

/// Run the probe pipeline: build, run, inspect, collect evidence.
pub fn run_probe(config: &ProbeConfig) -> Result<ProbeEvidence> {
    validate_run_args(
        &config.run_args,
        config.allow_unsafe_run_args,
        &config.context,
    )?;

    let rt = config.runtime.to_string();
    let image_tag = format!("dgossgen-probe-{}", std::process::id());
    let container_name = format!("dgossgen-probe-{}", std::process::id());
    let cleanup = ProbeCleanup::new(rt.clone(), container_name.clone(), image_tag.clone());

    // Step 1: Build the image
    let mut build_cmd = Command::new(&rt);
    build_cmd.arg("build");

    if let Some(target) = &config.target {
        build_cmd.args(["--target", target]);
    }

    for (key, val) in &config.build_args {
        build_cmd.arg("--build-arg");
        build_cmd.arg(format!("{}={}", key, val));
    }

    build_cmd
        .args(["-f", &config.dockerfile])
        .args(["-t", &image_tag])
        .arg(&config.context);

    let build_output = build_cmd
        .output()
        .with_context(|| format!("running {} build", rt))?;

    if !build_output.status.success() {
        bail!(
            "{} build failed:\n{}",
            rt,
            String::from_utf8_lossy(&build_output.stderr)
        );
    }
    cleanup.mark_image_created();

    // Step 2: Run the container
    let mut run_cmd = Command::new(&rt);
    run_cmd.args(["run", "-d", "--name", &container_name]);

    if config.network_isolation {
        run_cmd.args(["--network", "none"]);
    }

    // Add any extra run args
    for arg in &config.run_args {
        run_cmd.arg(arg);
    }

    run_cmd.arg(&image_tag);

    let run_output = run_cmd
        .output()
        .with_context(|| format!("running {} run", rt))?;

    if !run_output.status.success() {
        bail!(
            "{} run failed:\n{}",
            rt,
            String::from_utf8_lossy(&run_output.stderr)
        );
    }
    cleanup.mark_container_created();

    // Step 3: Collect evidence (with timeout)
    collect_evidence(
        &rt,
        &container_name,
        &image_tag,
        config.timeout,
        &config.policy,
    )
}

fn validate_run_args(run_args: &[String], allow_unsafe: bool, context: &str) -> Result<()> {
    if allow_unsafe {
        return Ok(());
    }

    for arg in run_args {
        validate_single_run_arg(arg, context)?;
    }
    Ok(())
}

fn validate_single_run_arg(arg: &str, context: &str) -> Result<()> {
    if arg.trim() != arg || arg.chars().any(char::is_whitespace) {
        bail!(
            "invalid --run-arg '{}': only single-token flags are accepted in safe mode; use --unsafe-run-arg to bypass",
            arg
        );
    }

    if arg == "--read-only" || arg == "--init" {
        return Ok(());
    }

    if let Some(value) = arg.strip_prefix("--env=") {
        if is_valid_key_value(value) {
            return Ok(());
        }
        bail!(
            "invalid --run-arg '{}': expected --env=KEY=VALUE format; use --unsafe-run-arg to bypass",
            arg
        );
    }

    if let Some(value) = arg.strip_prefix("--env-file=") {
        return validate_env_file_path(value, context);
    }

    if arg.starts_with("--cpus=")
        || arg.starts_with("--memory=")
        || arg.starts_with("--memory-swap=")
        || arg.starts_with("--cpuset-cpus=")
        || arg.starts_with("--cpuset-mems=")
        || arg.starts_with("--pids-limit=")
        || arg.starts_with("--ulimit=")
        || arg.starts_with("--tmpfs=")
        || arg.starts_with("--user=")
        || arg.starts_with("--workdir=")
        || arg.starts_with("--hostname=")
        || arg.starts_with("--shm-size=")
    {
        return Ok(());
    }

    if let Some(value) = arg.strip_prefix("--security-opt=") {
        if value == "no-new-privileges" || value == "no-new-privileges:true" {
            return Ok(());
        }
        bail!(
            "invalid --run-arg '{}': only --security-opt=no-new-privileges is allowed in safe mode; use --unsafe-run-arg to bypass",
            arg
        );
    }

    if arg == "--ipc=private" {
        return Ok(());
    }

    bail!(
        "blocked --run-arg '{}': not allowlisted in safe mode; use --unsafe-run-arg to bypass",
        arg
    );
}

/// Safe-mode containment check for a `--env-file=PATH` value.
///
/// The previous check rejected only paths that were absolute or began with
/// `..`, so an embedded traversal such as `x/../../../etc/passwd` slipped
/// through. Docker resolves a relative `--env-file` path against the CLI's
/// working directory, so resolve it the same way, then require the
/// canonicalized result to live inside the canonicalized build context.
/// Canonicalization resolves `..` segments and symlinks on both sides and
/// fails for a path that does not exist, so this rejects embedded traversal,
/// absolute escapes, symlinks pointing outside the context, and missing files.
fn validate_env_file_path(value: &str, context: &str) -> Result<()> {
    if value.is_empty() {
        bail!("invalid --run-arg '--env-file=': empty path; use --unsafe-run-arg to bypass");
    }

    let context_root = std::fs::canonicalize(context).with_context(|| {
        format!(
            "resolving build context '{}' for --env-file validation",
            context
        )
    })?;

    let candidate = Path::new(value);
    let resolved = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        std::env::current_dir()
            .context("determining current directory for --env-file validation")?
            .join(candidate)
    };

    let canonical = std::fs::canonicalize(&resolved).map_err(|_| {
        anyhow::anyhow!(
            "invalid --run-arg '--env-file={}': path does not exist or is not accessible; use --unsafe-run-arg to bypass",
            value
        )
    })?;

    if !canonical.starts_with(&context_root) {
        bail!(
            "invalid --run-arg '--env-file={}': path escapes the build context '{}'; use --unsafe-run-arg to bypass",
            value,
            context_root.display()
        );
    }

    if !canonical.is_file() {
        bail!(
            "invalid --run-arg '--env-file={}': not a regular file; use --unsafe-run-arg to bypass",
            value
        );
    }

    Ok(())
}

fn is_valid_key_value(value: &str) -> bool {
    let Some((key, _)) = value.split_once('=') else {
        return false;
    };
    !key.is_empty()
        && key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '.')
}

fn run_command_with_timeout(
    mut command: Command,
    timeout: Duration,
) -> Result<std::process::Output> {
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    let mut child = command.spawn().with_context(|| "spawning command")?;
    let started = Instant::now();

    loop {
        if let Some(_status) = child.try_wait().with_context(|| "polling command status")? {
            return child
                .wait_with_output()
                .with_context(|| "collecting command output");
        }

        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            bail!("command timed out after {:?}", timeout);
        }

        std::thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Debug)]
struct ProbeCleanup {
    runtime: String,
    container_name: String,
    image_tag: String,
    container_created: AtomicBool,
    image_created: AtomicBool,
}

impl ProbeCleanup {
    fn new(runtime: String, container_name: String, image_tag: String) -> Self {
        Self {
            runtime,
            container_name,
            image_tag,
            container_created: AtomicBool::new(false),
            image_created: AtomicBool::new(false),
        }
    }

    fn mark_container_created(&self) {
        self.container_created.store(true, Ordering::Relaxed);
    }

    fn mark_image_created(&self) {
        self.image_created.store(true, Ordering::Relaxed);
    }
}

impl Drop for ProbeCleanup {
    fn drop(&mut self) {
        if self.container_created.load(Ordering::Relaxed) {
            let _ = Command::new(&self.runtime)
                .args(["rm", "-f", &self.container_name])
                .output();
        }

        if self.image_created.load(Ordering::Relaxed) {
            let _ = Command::new(&self.runtime)
                .args(["rmi", &self.image_tag])
                .output();
        }
    }
}

fn collect_evidence(
    runtime: &str,
    container: &str,
    image: &str,
    timeout: Duration,
    policy: &PolicyConfig,
) -> Result<ProbeEvidence> {
    let mut evidence = ProbeEvidence::default();

    // Inspect the image
    let mut inspect_cmd = Command::new(runtime);
    inspect_cmd.args(["image", "inspect", image]);
    let inspect_output =
        run_command_with_timeout(inspect_cmd, timeout).with_context(|| "image inspect")?;

    if inspect_output.status.success() {
        let json_str = String::from_utf8_lossy(&inspect_output.stdout);
        if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&json_str) {
            redact_inspect_env(&mut val, policy);
            evidence.image_config = Some(val);
        }
    }

    // Check running processes. Procps `ps aux` (11 columns, COMMAND last) and
    // BusyBox `ps` (4 columns: PID USER TIME COMMAND) differ in layout, so
    // parsing is header-driven rather than fixed-index. A collector that could
    // not run, or ran but yielded nothing parseable, records a diagnostic
    // instead of silently reporting zero processes.
    let (processes, ps_diag) = collect_processes(runtime, container, timeout);
    evidence.running_processes = processes;
    if let Some(diag) = ps_diag {
        evidence.diagnostics.push(diag);
    }

    // Check open ports. Prefer `ss`; fall back to `netstat` for images (stock
    // Alpine/BusyBox) that ship netstat but not ss. If neither tool is present
    // the scan is reported as skipped rather than as "no ports listening".
    let (ports, ports_diag) = collect_ports(runtime, container, timeout);
    evidence.listening_ports = ports;
    if let Some(diag) = ports_diag {
        evidence.diagnostics.push(diag);
    }

    // Check user
    let mut id_cmd = Command::new(runtime);
    id_cmd.args(["exec", container, "id"]);
    match run_command_with_timeout(id_cmd, timeout) {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
            evidence.user = Some(text);
        }
        _ => evidence.diagnostics.push(
            "user probe: `id` is unavailable in the container; user evidence not collected"
                .to_string(),
        ),
    }

    // Structured env keeps multi-line values in one entry, so redaction can't miss a continuation line.
    let mut env_cmd = Command::new(runtime);
    env_cmd.args([
        "container",
        "inspect",
        "--format",
        "{{json .Config.Env}}",
        container,
    ]);
    let env_output = run_command_with_timeout(env_cmd, timeout);

    if let Ok(output) = env_output {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            evidence.env_vars = parse_env_entries(&text, policy);
        }
    }

    Ok(evidence)
}

/// Collect the container's running processes, tolerating both procps and
/// BusyBox `ps`. Returns the parsed command strings and, when nothing could be
/// gathered, a diagnostic explaining why.
///
/// `ps aux` is tried first (procps/coreutils images). If it fails to run or
/// yields no parseable rows, plain `ps` is tried, which is what BusyBox and
/// some slim images accept. A running container always has at least PID 1, so
/// an empty result after both attempts means the collector, not the container,
/// came up empty — hence the diagnostic.
fn collect_processes(
    runtime: &str,
    container: &str,
    timeout: Duration,
) -> (Vec<String>, Option<String>) {
    for args in [
        ["exec", container, "ps", "aux"],
        ["exec", container, "ps", ""],
    ] {
        let mut cmd = Command::new(runtime);
        // The second attempt carries an empty trailing arg; drop it so BusyBox
        // `ps` is invoked with no operands.
        cmd.args(args.iter().filter(|a| !a.is_empty()));
        if let Ok(output) = run_command_with_timeout(cmd, timeout) {
            if output.status.success() {
                let procs = parse_ps_output(&String::from_utf8_lossy(&output.stdout));
                if !procs.is_empty() {
                    return (procs, None);
                }
            }
        }
    }
    (
        Vec::new(),
        Some(
            "process probe: `ps` is unavailable or produced no parseable output in the \
             container; process evidence not collected"
                .to_string(),
        ),
    )
}

/// Collect listening TCP ports, preferring `ss` and falling back to `netstat`.
///
/// `netstat` is tried not only when `ss` fails to run, but also when `ss`
/// exits successfully yet yields no parseable ports: a stripped or non-standard
/// `ss` on a minimal image can exit 0 with output this parser does not
/// understand, and a cross-check with `netstat` recovers the evidence instead
/// of silently concluding there are no listeners.
///
/// A diagnostic is emitted only when *neither* tool could run at all. A tool
/// that ran successfully and reported zero listeners is a legitimate result
/// (a container may genuinely expose no ports), so that case returns an empty
/// list without a diagnostic — flagging it would false-positive on every
/// portless container.
fn collect_ports(
    runtime: &str,
    container: &str,
    timeout: Duration,
) -> (Vec<(u16, String)>, Option<String>) {
    let mut ss_ran = false;
    let mut ss_cmd = Command::new(runtime);
    ss_cmd.args(["exec", container, "ss", "-tlnp"]);
    if let Ok(output) = run_command_with_timeout(ss_cmd, timeout) {
        if output.status.success() {
            ss_ran = true;
            let ports = parse_ss_ports(&String::from_utf8_lossy(&output.stdout));
            if !ports.is_empty() {
                return (ports, None);
            }
        }
    }

    let mut netstat_cmd = Command::new(runtime);
    netstat_cmd.args(["exec", container, "netstat", "-tln"]);
    if let Ok(output) = run_command_with_timeout(netstat_cmd, timeout) {
        if output.status.success() {
            return (
                parse_netstat_ports(&String::from_utf8_lossy(&output.stdout)),
                None,
            );
        }
    }

    if ss_ran {
        // `ss` worked and reported no listeners; `netstat` is merely absent.
        // Zero listeners is a valid result, so there is nothing to diagnose.
        (Vec::new(), None)
    } else {
        (
            Vec::new(),
            Some(
                "port probe: neither `ss` nor `netstat` is available in the container; \
                 no port evidence collected"
                    .to_string(),
            ),
        )
    }
}

/// Replace secret-keyed values in every `Env` array of `image inspect` JSON with the placeholder.
fn redact_inspect_env(value: &mut serde_json::Value, policy: &PolicyConfig) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                if key == "Env" {
                    if let serde_json::Value::Array(items) = child {
                        for item in items.iter_mut() {
                            if let serde_json::Value::String(pair) = item {
                                if let Some((k, _)) = pair.split_once('=') {
                                    if policy.is_secret_key(k) {
                                        *pair = format!("{k}={REDACTED_PLACEHOLDER}");
                                    }
                                }
                            }
                        }
                    }
                } else {
                    redact_inspect_env(child, policy);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                redact_inspect_env(item, policy);
            }
        }
        _ => {}
    }
}

/// Parse a JSON `Config.Env` array into key/value pairs, redacting every secret-named key's value.
fn parse_env_entries(json: &str, policy: &PolicyConfig) -> Vec<(String, String)> {
    let entries: Vec<String> = serde_json::from_str(json.trim()).unwrap_or_default();
    entries
        .iter()
        .filter_map(|entry| entry.split_once('='))
        .map(|(key, val)| {
            let value = if policy.is_secret_key(key) {
                REDACTED_PLACEHOLDER.to_string()
            } else {
                val.to_string()
            };
            (key.to_string(), value)
        })
        .collect()
}

/// Parse the executable of each process from `ps` output, tolerating both the
/// procps `ps aux` layout (11 columns, `COMMAND` last) and the BusyBox layout
/// (`PID USER TIME COMMAND`, 4 columns). The command column is located from the
/// header rather than assumed at a fixed index, so neither layout silently
/// discards every row.
///
/// Only the first token of the command column is kept — the executable, not its
/// arguments — matching the original procps behavior. `merge_evidence` raises
/// confidence when a `ProcessRunning` name is a substring of a collected entry,
/// so keeping the whole argument vector would let an unrelated process raise
/// confidence merely by naming the target in an argument (e.g. a
/// `wait-for-it redis:6379` wrapper confirming a `redis` assertion).
fn parse_ps_output(text: &str) -> Vec<String> {
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    // procps uses COMMAND, BusyBox uses COMMAND, some BSD variants use ARGS/CMD.
    let Some(cmd_idx) = header.split_whitespace().position(|tok| {
        let upper = tok.to_ascii_uppercase();
        upper == "COMMAND" || upper == "CMD" || upper == "ARGS"
    }) else {
        return Vec::new();
    };

    let mut processes = Vec::new();
    for line in lines {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if let Some(executable) = parts.get(cmd_idx) {
            processes.push((*executable).to_string());
        }
    }
    processes
}

/// Parse all listening TCP ports from `ss -tlnp` output (skipping the header).
fn parse_ss_ports(text: &str) -> Vec<(u16, String)> {
    text.lines()
        .skip(1)
        .filter_map(parse_ss_port)
        .map(|port| (port, "tcp".to_string()))
        .collect()
}

/// Parse a port number from a single `ss -tlnp` line.
fn parse_ss_port(line: &str) -> Option<u16> {
    // ss output: State Recv-Q Send-Q Local Address:Port ...
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() >= 4 {
        let addr_port = parts[3];
        if let Some(colon_pos) = addr_port.rfind(':') {
            return addr_port[colon_pos + 1..].parse().ok();
        }
    }
    None
}

/// Parse all listening TCP ports from `netstat -tln` output. Only `tcp`/`tcp6`
/// rows in the `LISTEN` state are considered; the local address is the fourth
/// column and the port follows its last colon (handling IPv6 `:::80`).
fn parse_netstat_ports(text: &str) -> Vec<(u16, String)> {
    let mut ports = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4 && parts[0].starts_with("tcp") && parts.contains(&"LISTEN") {
            if let Some(colon_pos) = parts[3].rfind(':') {
                if let Ok(port) = parts[3][colon_pos + 1..].parse::<u16>() {
                    ports.push((port, "tcp".to_string()));
                }
            }
        }
    }
    ports
}

/// Merge probe evidence into an existing RuntimeContract, raising confidence
/// where evidence confirms static analysis.
pub fn merge_evidence(contract: &mut RuntimeContract, evidence: &ProbeEvidence) {
    // Match evidence on port *and* protocol. All probe port evidence is TCP
    // (ss/netstat scan TCP only), so matching on the number alone would let a
    // discovered TCP listener confirm a same-numbered UDP assertion — e.g. a
    // DNS image declaring `53/udp` and `53/tcp` would see its UDP assertion
    // promoted to High with no UDP evidence at all.
    let evidence_confirms = |port: &u16, protocol: Protocol| {
        evidence
            .listening_ports
            .iter()
            .any(|(p, proto)| p == port && proto.parse::<Protocol>() == Ok(protocol))
    };

    // Raise confidence on port assertions that are confirmed
    for assertion in &mut contract.assertions {
        match &assertion.kind {
            AssertionKind::PortListening { port, protocol } => {
                if evidence_confirms(port, *protocol) {
                    assertion.confidence = Confidence::High;
                }
            }
            AssertionKind::ProcessRunning { name }
                if evidence
                    .running_processes
                    .iter()
                    .any(|p| p.contains(name.as_str())) =>
            {
                assertion.confidence = Confidence::High;
            }
            _ => {}
        }
    }

    // Add new evidence-based assertions for discovered ports not already
    // asserted *for the same protocol*, so a discovered TCP listener is not
    // suppressed by a same-numbered UDP assertion.
    for (port, proto) in &evidence.listening_ports {
        // Probe evidence carries the protocol as a raw string; map it onto the
        // typed enum, defaulting unknown values to tcp.
        let protocol: Protocol = proto.parse().unwrap_or_default();
        let already_exists = contract.assertions.iter().any(|a| {
            matches!(
                &a.kind,
                AssertionKind::PortListening { port: p, protocol: pr }
                    if p == port && *pr == protocol
            )
        });
        if !already_exists {
            contract.assertions.push(ContractAssertion::new(
                AssertionKind::PortListening {
                    protocol,
                    port: *port,
                },
                "probe: discovered listening port",
                0,
                Confidence::High,
            ));
        }
    }
}

/// Check if a container runtime is available.
pub fn check_runtime(runtime: ContainerRuntime) -> Result<()> {
    let rt = runtime.to_string();
    let output = Command::new(&rt)
        .arg("version")
        .output()
        .with_context(|| format!("{} not found or not accessible", rt))?;

    if !output.status.success() {
        bail!("{} is not running or not accessible", rt);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ss_port() {
        assert_eq!(parse_ss_port("LISTEN 0 128 *:8080 *:*"), Some(8080));
        assert_eq!(parse_ss_port("LISTEN 0 128 0.0.0.0:3000 *:*"), Some(3000));
    }

    #[test]
    fn test_parse_ss_ports_skips_header() {
        let out = "State  Recv-Q Send-Q Local Address:Port Peer Address:Port\n\
                   LISTEN 0      128    0.0.0.0:8080       0.0.0.0:*\n\
                   LISTEN 0      128    [::]:443           [::]:*\n";
        assert_eq!(
            parse_ss_ports(out),
            vec![(8080, "tcp".to_string()), (443, "tcp".to_string())]
        );
    }

    #[test]
    fn test_parse_ps_output_procps_aux() {
        // procps `ps aux`: 11 columns, COMMAND is the last. Only the executable
        // token is kept, so the trailing `master process nginx` arguments are
        // dropped (they must not be matched against ProcessRunning names).
        let out = "USER  PID %CPU %MEM    VSZ   RSS TTY STAT START TIME COMMAND\n\
                   root    1  0.0  0.1  12345  6789 ?   Ss   10:00 0:00 nginx: master process nginx\n\
                   root   23  0.0  0.0   2345   456 ?   S    10:00 0:00 /bin/sh\n";
        let procs = parse_ps_output(out);
        assert_eq!(procs, vec!["nginx:".to_string(), "/bin/sh".to_string()]);
    }

    #[test]
    fn test_parse_ps_output_busybox_four_columns() {
        // BusyBox `ps`: 4 columns, PID USER TIME COMMAND. The old fixed index
        // (>= 11 cols, parts[10]) discarded every one of these rows. Arguments
        // (`-D`) are dropped; only the executable is kept.
        let out = "PID   USER     TIME   COMMAND\n\
                   1     root     0:00   nginx: master process\n\
                   7     root     0:00   /usr/sbin/sshd -D\n";
        let procs = parse_ps_output(out);
        assert_eq!(
            procs,
            vec!["nginx:".to_string(), "/usr/sbin/sshd".to_string()]
        );
    }

    #[test]
    fn test_parse_ps_output_executable_excludes_arguments() {
        // A ProcessRunning{name} must not be confirmed by an unrelated process
        // that merely names the target in an argument, so arguments are not
        // retained in the collected process list.
        let out = "PID USER TIME COMMAND\n\
                   1   root 0:00 sh -c wait-for-it redis:6379\n";
        let procs = parse_ps_output(out);
        assert_eq!(procs, vec!["sh".to_string()]);
        assert!(!procs.iter().any(|p| p.contains("redis")));
    }

    #[test]
    fn test_parse_ps_output_handles_missing_header_or_command_column() {
        assert!(parse_ps_output("").is_empty());
        // A header without a recognizable command column yields nothing rather
        // than misattributing an arbitrary field as the command.
        assert!(parse_ps_output("PID USER TIME\n1 root 0:00").is_empty());
    }

    #[test]
    fn test_collect_processes_reports_diagnostic_when_tool_missing() {
        // A runtime that cannot be spawned makes every attempt fail; the
        // collector must report rather than silently return success.
        let (procs, diag) = collect_processes(
            "dgossgen-runtime-does-not-exist",
            "c",
            Duration::from_secs(1),
        );
        assert!(procs.is_empty());
        assert!(diag.unwrap().contains("process evidence not collected"));
    }

    #[test]
    fn test_collect_ports_reports_diagnostic_when_tools_missing() {
        let (ports, diag) = collect_ports(
            "dgossgen-runtime-does-not-exist",
            "c",
            Duration::from_secs(1),
        );
        assert!(ports.is_empty());
        let diag = diag.unwrap();
        assert!(diag.contains("ss"));
        assert!(diag.contains("netstat"));
    }

    #[test]
    fn test_parse_netstat_ports_listening_only() {
        // netstat -tln: LISTEN rows for tcp and tcp6, plus noise that must be
        // ignored (header lines and an ESTABLISHED connection).
        let out = "Active Internet connections (only servers)\n\
                   Proto Recv-Q Send-Q Local Address  Foreign Address State\n\
                   tcp        0      0 0.0.0.0:8080   0.0.0.0:*       LISTEN\n\
                   tcp6       0      0 :::443         :::*            LISTEN\n\
                   tcp        0      0 10.0.0.2:54321 10.0.0.3:5432   ESTABLISHED\n";
        assert_eq!(
            parse_netstat_ports(out),
            vec![(8080, "tcp".to_string()), (443, "tcp".to_string())]
        );
    }

    #[test]
    fn test_parse_netstat_ports_empty_when_no_listeners() {
        let out = "Active Internet connections (only servers)\n\
                   Proto Recv-Q Send-Q Local Address Foreign Address State\n";
        assert!(parse_netstat_ports(out).is_empty());
    }

    #[test]
    fn test_parse_env_entries_redacts_secrets() {
        let raw = r#"["PATH=/usr/bin","API_TOKEN=abc123","DB_PASSWORD=p=a=ss","LANG=C.UTF-8"]"#;
        let vars = parse_env_entries(raw, &PolicyConfig::default());

        let get = |k: &str| {
            vars.iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("PATH"), Some("/usr/bin"));
        assert_eq!(get("LANG"), Some("C.UTF-8"));
        assert_eq!(get("API_TOKEN"), Some(REDACTED_PLACEHOLDER));
        assert_eq!(get("DB_PASSWORD"), Some(REDACTED_PLACEHOLDER));
        assert!(
            !vars
                .iter()
                .any(|(_, v)| v.contains("abc123") || v.contains("p=a=ss")),
            "no secret value may survive in collected env_vars"
        );
    }

    #[test]
    fn test_parse_env_entries_redacts_multiline_secret_whole() {
        let raw = "[\"DB_PASSWORD=hunter2\\nPUBLIC=tail\",\"LANG=C\"]\n";
        let vars = parse_env_entries(raw, &PolicyConfig::default());

        assert_eq!(
            vars,
            vec![
                ("DB_PASSWORD".to_string(), REDACTED_PLACEHOLDER.to_string()),
                ("LANG".to_string(), "C".to_string()),
            ]
        );
    }

    #[test]
    fn test_parse_env_entries_tolerates_null_or_garbage() {
        assert!(parse_env_entries("null\n", &PolicyConfig::default()).is_empty());
        assert!(parse_env_entries("not json", &PolicyConfig::default()).is_empty());
    }

    #[test]
    fn test_redact_inspect_env_sanitizes_config_env() {
        let mut val = serde_json::json!([{
            "Config": { "Env": ["PATH=/usr/bin", "DB_PASSWORD=hunter2"] },
            "ContainerConfig": { "Env": ["API_TOKEN=abc123", "LANG=C.UTF-8"] }
        }]);
        redact_inspect_env(&mut val, &PolicyConfig::default());

        let dumped = serde_json::to_string(&val).unwrap();
        assert!(!dumped.contains("hunter2"), "secret leaked in Config.Env");
        assert!(
            !dumped.contains("abc123"),
            "secret leaked in ContainerConfig.Env"
        );
        // Non-secret entries and the keys of secret entries are preserved.
        assert!(dumped.contains("PATH=/usr/bin"));
        assert!(dumped.contains("LANG=C.UTF-8"));
        assert!(dumped.contains("DB_PASSWORD=***REDACTED***"));
        assert!(dumped.contains("API_TOKEN=***REDACTED***"));
    }

    #[test]
    fn test_parse_env_entries_honors_custom_patterns() {
        let policy = PolicyConfig {
            secret_patterns: vec!["INTERNAL".to_string()],
            ..PolicyConfig::default()
        };
        let raw = r#"["INTERNAL_URL=https://svc.internal","API_TOKEN=abc123"]"#;
        let vars = parse_env_entries(raw, &policy);

        let get = |k: &str| {
            vars.iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("INTERNAL_URL"), Some(REDACTED_PLACEHOLDER));
        // TOKEN is a default pattern but not in the custom list, so it is kept.
        assert_eq!(get("API_TOKEN"), Some("abc123"));
    }

    #[test]
    fn test_runtime_from_str() {
        assert_eq!(
            "docker".parse::<ContainerRuntime>().unwrap(),
            ContainerRuntime::Docker
        );
        assert_eq!(
            "podman".parse::<ContainerRuntime>().unwrap(),
            ContainerRuntime::Podman
        );
        assert!("invalid".parse::<ContainerRuntime>().is_err());
    }

    #[test]
    fn test_merge_evidence_raises_confidence() {
        use crate::parser::PortSpec;
        use crate::Protocol;

        let mut contract = RuntimeContract {
            exposed_ports: vec![PortSpec {
                port: 8080,
                protocol: Protocol::Tcp,
            }],
            assertions: vec![ContractAssertion::new(
                AssertionKind::PortListening {
                    protocol: Protocol::Tcp,
                    port: 8080,
                },
                "EXPOSE 8080",
                5,
                Confidence::Medium,
            )],
            ..Default::default()
        };

        let evidence = ProbeEvidence {
            listening_ports: vec![(8080, "tcp".to_string())],
            ..Default::default()
        };

        merge_evidence(&mut contract, &evidence);
        assert_eq!(contract.assertions[0].confidence, Confidence::High);
    }

    #[test]
    fn test_merge_evidence_is_protocol_aware() {
        // A DNS-style image declares a UDP port statically. Probe evidence is
        // always TCP, so a TCP listener on the same number must neither promote
        // the UDP assertion nor suppress the real TCP listener.
        let mut contract = RuntimeContract {
            assertions: vec![ContractAssertion::new(
                AssertionKind::PortListening {
                    protocol: Protocol::Udp,
                    port: 53,
                },
                "EXPOSE 53/udp",
                1,
                Confidence::Medium,
            )],
            ..Default::default()
        };

        let evidence = ProbeEvidence {
            listening_ports: vec![(53, "tcp".to_string())],
            ..Default::default()
        };

        merge_evidence(&mut contract, &evidence);

        // The UDP assertion is not promoted by TCP-only evidence.
        let udp = contract
            .assertions
            .iter()
            .find(|a| {
                matches!(
                    &a.kind,
                    AssertionKind::PortListening {
                        protocol: Protocol::Udp,
                        port: 53
                    }
                )
            })
            .expect("UDP assertion preserved");
        assert_eq!(udp.confidence, Confidence::Medium);

        // The observed TCP listener is added as its own High-confidence
        // assertion instead of being suppressed by the UDP assertion.
        let tcp = contract
            .assertions
            .iter()
            .find(|a| {
                matches!(
                    &a.kind,
                    AssertionKind::PortListening {
                        protocol: Protocol::Tcp,
                        port: 53
                    }
                )
            })
            .expect("TCP listener added");
        assert_eq!(tcp.confidence, Confidence::High);
        assert_eq!(contract.assertions.len(), 2);
    }

    #[test]
    fn test_validate_run_args_accepts_allowlisted_flags() {
        let args = vec![
            "--read-only".to_string(),
            "--init".to_string(),
            "--env=APP_ENV=prod".to_string(),
            "--cpus=1.5".to_string(),
            "--memory=256m".to_string(),
            "--security-opt=no-new-privileges".to_string(),
            "--ipc=private".to_string(),
        ];
        assert!(validate_run_args(&args, false, ".").is_ok());
    }

    #[test]
    fn test_validate_run_args_rejects_dangerous_flags_in_safe_mode() {
        let args = vec![
            "--privileged".to_string(),
            "--network=host".to_string(),
            "-v=/:/host".to_string(),
        ];
        for arg in args {
            let err = validate_run_args(&[arg], false, ".")
                .unwrap_err()
                .to_string();
            assert!(err.contains("unsafe-run-arg"));
        }
    }

    #[test]
    fn test_validate_run_args_unsafe_mode_allows_anything() {
        let args = vec![
            "--privileged".to_string(),
            "--network=host".to_string(),
            "--volume=/tmp:/tmp".to_string(),
        ];
        assert!(validate_run_args(&args, true, ".").is_ok());
    }

    #[test]
    fn test_env_file_inside_context_is_accepted() {
        let ctx = tempfile::tempdir().unwrap();
        let env_path = ctx.path().join(".env");
        std::fs::write(&env_path, "APP_ENV=prod\n").unwrap();

        let arg = format!("--env-file={}", env_path.display());
        assert!(validate_single_run_arg(&arg, ctx.path().to_str().unwrap()).is_ok());
    }

    #[test]
    fn test_env_file_empty_path_is_rejected() {
        let ctx = tempfile::tempdir().unwrap();
        let err = validate_single_run_arg("--env-file=", ctx.path().to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("unsafe-run-arg"), "{err}");
    }

    #[test]
    fn test_env_file_embedded_traversal_is_rejected() {
        let ctx = tempfile::tempdir().unwrap();
        // Classic embedded traversal: never accepted in safe mode.
        let err = validate_single_run_arg(
            "--env-file=x/../../../etc/passwd",
            ctx.path().to_str().unwrap(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("unsafe-run-arg"), "{err}");
    }

    #[test]
    fn test_env_file_escaping_context_is_rejected() {
        // A file that exists but lives outside the context (every path
        // component is real, so canonicalization succeeds and the containment
        // check — not the existence check — is what rejects it).
        let parent = tempfile::tempdir().unwrap();
        let ctx = parent.path().join("context");
        std::fs::create_dir(&ctx).unwrap();
        let outside = parent.path().join("outside.env");
        std::fs::write(&outside, "SECRET=1\n").unwrap();

        let arg = format!("--env-file={}/../outside.env", ctx.display());
        let err = validate_single_run_arg(&arg, ctx.to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("escapes the build context"), "{err}");
        assert!(err.contains("unsafe-run-arg"), "{err}");
    }

    #[test]
    fn test_env_file_nonexistent_is_rejected() {
        let ctx = tempfile::tempdir().unwrap();
        let arg = format!("--env-file={}/missing.env", ctx.path().display());
        let err = validate_single_run_arg(&arg, ctx.path().to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not exist"), "{err}");
        assert!(err.contains("unsafe-run-arg"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn test_env_file_symlink_escaping_context_is_rejected() {
        let parent = tempfile::tempdir().unwrap();
        let ctx = parent.path().join("context");
        std::fs::create_dir(&ctx).unwrap();
        let outside = parent.path().join("outside.env");
        std::fs::write(&outside, "SECRET=1\n").unwrap();

        // A symlink living inside the context but pointing outside it: the
        // canonicalized target escapes the context and must be rejected.
        let link = ctx.join("link.env");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        let arg = format!("--env-file={}", link.display());
        let err = validate_single_run_arg(&arg, ctx.to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("escapes the build context"), "{err}");
    }

    #[test]
    fn test_run_command_with_timeout_success() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "printf ok"]);
        let output = run_command_with_timeout(cmd, Duration::from_secs(1)).unwrap();
        assert!(output.status.success());
        assert_eq!(String::from_utf8_lossy(&output.stdout), "ok");
    }

    #[test]
    fn test_run_command_with_timeout_kills_hanging_command() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 1"]);
        let err = run_command_with_timeout(cmd, Duration::from_millis(10))
            .unwrap_err()
            .to_string();
        assert!(err.contains("timed out"));
    }

    #[test]
    fn test_probe_cleanup_drop_is_non_fatal_without_runtime() {
        let cleanup = ProbeCleanup::new(
            "runtime-does-not-exist".to_string(),
            "container".to_string(),
            "image".to_string(),
        );
        cleanup.mark_container_created();
        cleanup.mark_image_created();
    }
}
