use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum HealthFailureType {
    SandboxShimMissing,
    CommandNotFound,
    RuntimeVersionMismatch,
    PortAlreadyInUse,
    MissingDependency,
    MissingEnvironmentVariable,
    AuthenticationFailure,
    JsonRpcHandshakeTimeout,
    ServerCrashOnStartup,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FailureClassification {
    pub failure_type: HealthFailureType,
    pub summary: String,
    pub explanation: String,
    pub suggestion: String,
}

#[derive(Debug, Clone, Copy)]
pub enum CheckPhase {
    SandboxPreflight,
    RuntimeCheck,
    CommandResolution,
    Handshake,
}

#[derive(Debug, Clone)]
pub struct FailureContext {
    pub phase: CheckPhase,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub env_keys: Vec<String>,
    pub reason: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
}

type RuleFn = fn(&FailureContext, &str) -> Option<FailureClassification>;

const RULES: &[RuleFn] = &[
    rule_sandbox_shim_missing,
    rule_jsonrpc_handshake_timeout,
    rule_command_not_found,
    rule_runtime_version_mismatch,
    rule_port_already_in_use,
    rule_missing_environment_variable,
    rule_authentication_failure,
    rule_missing_dependency,
    rule_server_crash_on_startup,
];

pub fn classify_failure(context: &FailureContext) -> FailureClassification {
    let searchable = searchable_text(context);

    for rule in RULES {
        if let Some(classification) = rule(context, &searchable) {
            return classification;
        }
    }

    FailureClassification {
        failure_type: HealthFailureType::Unknown,
        summary: "Health check failed with an unclassified error".to_string(),
        explanation: context.reason.clone(),
        suggestion:
            "Review raw stderr and command arguments, then rerun health check after adjustments."
                .to_string(),
    }
}

fn searchable_text(context: &FailureContext) -> String {
    [
        context.reason.to_ascii_lowercase(),
        context.stderr.to_ascii_lowercase(),
        context
            .command
            .clone()
            .unwrap_or_default()
            .to_ascii_lowercase(),
        context
            .args
            .iter()
            .map(|value| value.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(" "),
    ]
    .join("\n")
}

fn rule_jsonrpc_handshake_timeout(
    context: &FailureContext,
    searchable: &str,
) -> Option<FailureClassification> {
    if context.timed_out
        || contains_any(
            searchable,
            &[
                "timed out waiting for initialize handshake response",
                "initialize handshake timed out",
            ],
        )
    {
        return Some(FailureClassification {
            failure_type: HealthFailureType::JsonRpcHandshakeTimeout,
            summary: "JSON-RPC initialize handshake timed out".to_string(),
            explanation:
                "The server process started, but no initialize response arrived within the timeout window."
                    .to_string(),
            suggestion:
                "Confirm startup prerequisites, then increase startup readiness (for example by fixing blocking startup work).".to_string(),
        });
    }

    None
}

fn rule_sandbox_shim_missing(
    context: &FailureContext,
    searchable: &str,
) -> Option<FailureClassification> {
    if matches!(context.phase, CheckPhase::SandboxPreflight)
        || contains_any(
            searchable,
            &[
                "sandbox shim",
                "shim validation failed",
                "shim is missing",
                "shim is empty",
                "shim is not executable",
                "shim appears corrupted",
            ],
        )
    {
        return Some(FailureClassification {
            failure_type: HealthFailureType::SandboxShimMissing,
            summary: "Sandbox shim missing or invalid".to_string(),
            explanation:
                "Sandbox mode is enabled, but the required shim file is missing or corrupted. Startup is fail-closed until shim integrity is restored.".to_string(),
            suggestion:
                "Regenerate the sandbox shim from Server Details, then rerun health check."
                    .to_string(),
        });
    }

    None
}

fn rule_command_not_found(
    context: &FailureContext,
    searchable: &str,
) -> Option<FailureClassification> {
    if matches!(
        context.phase,
        CheckPhase::RuntimeCheck | CheckPhase::CommandResolution
    ) && contains_any(
        searchable,
        &[
            "not found on path",
            "was not found as an executable",
            "command not found",
            "is not recognized as an internal or external command",
            "no such file or directory",
            "spawn",
            "enoent",
        ],
    ) {
        return Some(FailureClassification {
            failure_type: HealthFailureType::CommandNotFound,
            summary: "Command could not be resolved".to_string(),
            explanation:
                "The configured command or runtime executable is missing or not discoverable on PATH."
                    .to_string(),
            suggestion:
                "Install the required executable and ensure its install directory is available in PATH."
                    .to_string(),
        });
    }

    None
}

fn rule_runtime_version_mismatch(
    _context: &FailureContext,
    searchable: &str,
) -> Option<FailureClassification> {
    let has_runtime_hint = contains_any(searchable, &["node", "python", "runtime"]);
    let has_version_hint = contains_any(
        searchable,
        &[
            "version mismatch",
            "unsupported engine",
            "requires node",
            "requires python",
            "requires >= ",
            "minimum supported version",
            "must use version",
        ],
    );
    if has_runtime_hint && has_version_hint {
        return Some(FailureClassification {
            failure_type: HealthFailureType::RuntimeVersionMismatch,
            summary: "Runtime version does not satisfy server requirements".to_string(),
            explanation:
                "The installed runtime exists, but the server reports an incompatible runtime version."
                    .to_string(),
            suggestion:
                "Install the required runtime version and update your command to use that runtime."
                    .to_string(),
        });
    }

    None
}

fn rule_port_already_in_use(
    _context: &FailureContext,
    searchable: &str,
) -> Option<FailureClassification> {
    if contains_any(
        searchable,
        &[
            "eaddrinuse",
            "address already in use",
            "port already in use",
            "listen eaddrinuse",
            "bind: address already in use",
        ],
    ) {
        return Some(FailureClassification {
            failure_type: HealthFailureType::PortAlreadyInUse,
            summary: "Required network port is already in use".to_string(),
            explanation:
                "The server attempted to bind a local port, but another process already owns it."
                    .to_string(),
            suggestion:
                "Stop the conflicting process or change the server port configuration to an unused port."
                    .to_string(),
        });
    }

    None
}

fn rule_missing_dependency(
    _context: &FailureContext,
    searchable: &str,
) -> Option<FailureClassification> {
    if contains_any(
        searchable,
        &[
            "cannot find module",
            "module not found",
            "no module named",
            "modulenotfounderror",
            "importerror",
            "failed to resolve import",
            "shared object file: no such file",
            "dll load failed",
            "missing dependency",
        ],
    ) {
        return Some(FailureClassification {
            failure_type: HealthFailureType::MissingDependency,
            summary: "Server dependency is missing".to_string(),
            explanation:
                "Startup failed because one or more required packages, modules, or libraries are unavailable."
                    .to_string(),
            suggestion:
                "Install the missing dependency in the server runtime environment and retry health check."
                    .to_string(),
        });
    }

    None
}

fn rule_missing_environment_variable(
    context: &FailureContext,
    searchable: &str,
) -> Option<FailureClassification> {
    let has_env_phrase = contains_any(
        searchable,
        &[
            "environment variable",
            "env var",
            "env variable",
            "must be set",
            "not set",
            "missing env",
            "required env",
            "api key required",
        ],
    );
    let has_secret_like_key = contains_any(
        searchable,
        &[
            "_key",
            "_token",
            "_secret",
            "password",
            "credential",
            "auth",
        ],
    ) || context.env_keys.iter().any(|key| {
        let upper = key.to_ascii_uppercase();
        upper.contains("KEY")
            || upper.contains("TOKEN")
            || upper.contains("SECRET")
            || upper.contains("PASSWORD")
            || upper.contains("AUTH")
    });

    if has_env_phrase && has_secret_like_key {
        return Some(FailureClassification {
            failure_type: HealthFailureType::MissingEnvironmentVariable,
            summary: "Required environment variable is missing".to_string(),
            explanation:
                "The server requires specific environment variables that are unset or empty."
                    .to_string(),
            suggestion:
                "Populate the required environment variable keys in the server manifest configuration."
                    .to_string(),
        });
    }

    None
}

fn rule_authentication_failure(
    _context: &FailureContext,
    searchable: &str,
) -> Option<FailureClassification> {
    let has_auth_text = contains_any(
        searchable,
        &[
            "unauthorized",
            "authentication failed",
            "invalid api key",
            "invalid token",
            "token expired",
            "oauth",
            "forbidden",
            "http 401",
            "http 403",
            "status code 401",
            "status code 403",
        ],
    );

    if has_auth_text {
        return Some(FailureClassification {
            failure_type: HealthFailureType::AuthenticationFailure,
            summary: "Authentication failed during server startup".to_string(),
            explanation:
                "The server reached an upstream service, but credentials were rejected or missing scopes."
                    .to_string(),
            suggestion:
                "Verify credential values, token validity, and required permission scopes for the configured account."
                    .to_string(),
        });
    }

    None
}

fn rule_server_crash_on_startup(
    context: &FailureContext,
    searchable: &str,
) -> Option<FailureClassification> {
    let phase_matches = matches!(context.phase, CheckPhase::Handshake);
    let has_crash_signal = contains_any(
        searchable,
        &[
            "exited without returning initialize response",
            "panic",
            "fatal error",
            "segmentation fault",
            "aborted",
            "traceback",
            "process exited",
            "crash",
        ],
    ) || context.exit_code.unwrap_or(0) != 0;

    if phase_matches && has_crash_signal {
        return Some(FailureClassification {
            failure_type: HealthFailureType::ServerCrashOnStartup,
            summary: "Server process crashed during startup".to_string(),
            explanation:
                "The process terminated before completing MCP initialize, indicating startup instability."
                    .to_string(),
            suggestion:
                "Inspect raw stderr, then fix startup errors (dependencies, config, or runtime flags) before retrying."
                    .to_string(),
        });
    }

    None
}

fn contains_any(text: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|pattern| text.contains(pattern))
}
