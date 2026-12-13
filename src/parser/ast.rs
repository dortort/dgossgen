/// Represents a parsed Dockerfile.
#[derive(Debug, Clone)]
pub struct Dockerfile {
    pub global_args: Vec<ArgInstruction>,
    pub stages: Vec<Stage>,
    /// The active escape character, honoring a leading `# escape=` parser
    /// directive. `\` (the Docker default) unless the directive selects the
    /// backtick form (`` # escape=` ``), common for Windows Dockerfiles where a
    /// literal backslash is a path separator. Downstream passes that decode
    /// escapes — line continuation, ENV value decoding, and shell-word
    /// processing — read this so a Windows path like `C:\app` is not mangled.
    pub escape: char,
}

impl Dockerfile {
    /// Get the final (target) stage, or a named stage.
    pub fn resolve_target(&self, target: Option<&str>) -> Option<&Stage> {
        match target {
            Some(name) => self.stages.iter().find(|s| {
                s.alias
                    .as_ref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(name))
            }),
            None => self.stages.last(),
        }
    }
}

/// A single build stage (one FROM ... block).
#[derive(Debug, Clone)]
pub struct Stage {
    pub image: String,
    pub alias: Option<String>,
    pub from_line: usize,
    pub instructions: Vec<RawInstruction>,
}

/// A parsed Dockerfile instruction with its source line number and raw text.
#[derive(Debug, Clone)]
pub struct RawInstruction {
    pub line_number: usize,
    pub instruction: Instruction,
    pub raw: String,
}

/// A parsed ARG declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgInstruction {
    pub name: String,
    pub default: Option<String>,
}

/// The instruction types we handle for contract extraction.
#[derive(Debug, Clone)]
pub enum Instruction {
    From {
        image: String,
        alias: Option<String>,
    },
    Arg {
        name: String,
        default: Option<String>,
    },
    Env(Vec<(String, String)>),
    Workdir(String),
    User(String),
    /// Raw EXPOSE tokens (e.g. `["${PORT}", "8000-8010/udp"]`), kept unparsed so
    /// variable resolution and range expansion can run at extraction time.
    Expose(Vec<String>),
    Volume(Vec<String>),
    Copy {
        from_stage: Option<String>,
        sources: Vec<String>,
        dest: String,
        chmod: Option<String>,
    },
    Add {
        sources: Vec<String>,
        dest: String,
        chmod: Option<String>,
    },
    Run(CommandForm),
    Entrypoint(CommandForm),
    Cmd(CommandForm),
    Healthcheck {
        cmd: CommandForm,
        interval: Option<String>,
        timeout: Option<String>,
        start_period: Option<String>,
        retries: Option<u32>,
    },
    HealthcheckNone,
    Shell(Vec<String>),
}

/// EXPOSE port specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortSpec {
    pub port: u16,
    pub protocol: crate::Protocol,
}

/// Exec form vs shell form for CMD/ENTRYPOINT/RUN.
#[derive(Debug, Clone)]
pub enum CommandForm {
    Exec(Vec<String>),
    Shell(String),
}

impl CommandForm {
    /// Get the command as a flat string.
    pub fn to_string_lossy(&self) -> String {
        match self {
            CommandForm::Exec(parts) => parts.join(" "),
            CommandForm::Shell(s) => s.clone(),
        }
    }

    /// Try to extract the primary binary name.
    pub fn primary_binary(&self) -> Option<String> {
        match self {
            CommandForm::Exec(parts) => parts.first().and_then(|p| {
                std::path::Path::new(p)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
            }),
            CommandForm::Shell(s) => {
                // Try to find the first command in a shell string
                let trimmed = s.trim();
                let first_word = trimmed.split_whitespace().next()?;
                std::path::Path::new(first_word)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
            }
        }
    }
}
