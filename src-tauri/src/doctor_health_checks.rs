use crate::backend_error::BackendResult;
use crate::health_failure_classifier::{
    self, CheckPhase, FailureClassification, HealthFailureType,
};
use crate::manifest_store;
use crate::mcp_config_reader::{self, Server};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    env,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum HealthStatus {
    Healthy,
    Warning,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerHealth {
    pub name: String,
    pub client: mcp_config_reader::Client,
    pub command: Option<String>,
    pub status: HealthStatus,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_type: Option<HealthFailureType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_explanation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_stderr: Option<String>,
}

#[derive(Debug, Clone)]
struct CheckOutcome {
    status: HealthStatus,
    reason: String,
    classification: Option<FailureClassification>,
    raw_stderr: Option<String>,
}

impl CheckOutcome {
    fn healthy(reason: impl Into<String>) -> Self {
        Self {
            status: HealthStatus::Healthy,
            reason: reason.into(),
            classification: None,
            raw_stderr: None,
        }
    }

    fn warning(reason: impl Into<String>) -> Self {
        Self {
            status: HealthStatus::Warning,
            reason: reason.into(),
            classification: None,
            raw_stderr: None,
        }
    }

    fn classified_failure(
        server: &Server,
        phase: CheckPhase,
        reason: impl Into<String>,
        stderr: Option<String>,
        exit_code: Option<i32>,
        timed_out: bool,
    ) -> Self {
        let reason = reason.into();
        let stderr = sanitize_stderr(stderr.unwrap_or_default());
        let context = health_failure_classifier::FailureContext {
            phase,
            command: server.command.clone(),
            args: server.args.clone(),
            env_keys: server.env.keys().cloned().collect(),
            reason: reason.clone(),
            stderr: stderr.clone(),
            exit_code,
            timed_out,
        };

        let classification = health_failure_classifier::classify_failure(&context);

        Self {
            status: HealthStatus::Failed,
            reason: classification.summary.clone(),
            classification: Some(classification),
            raw_stderr: if stderr.is_empty() {
                None
            } else {
                Some(stderr)
            },
        }
    }
}

enum RequiredRuntime {
    Node,
    Python,
}

pub fn run_doctor_health_checks() -> BackendResult<Vec<ServerHealth>> {
    let servers = manifest_store::read_servers_from_manifest()?;
    Ok(servers
        .iter()
        .map(run_health_check_for_server)
        .collect::<Vec<_>>())
}

fn run_health_check_for_server(server: &Server) -> ServerHealth {
    let sandbox_preflight = check_sandbox_preflight(server);
    if sandbox_preflight.status == HealthStatus::Failed {
        return report(server, sandbox_preflight);
    }

    let runtime_check = check_required_runtime(server);
    if runtime_check.status == HealthStatus::Failed {
        return report(server, runtime_check);
    }

    let command_check = check_command_resolution(server);
    if command_check.status == HealthStatus::Failed {
        return report(server, command_check);
    }

    let handshake_check = check_initialize_handshake(server);
    if handshake_check.status == HealthStatus::Failed {
        return report(server, handshake_check);
    }

    let mut warnings = Vec::new();

    if runtime_check.status == HealthStatus::Warning {
        warnings.push(runtime_check.reason);
    }

    if command_check.status == HealthStatus::Warning {
        warnings.push(command_check.reason);
    }

    if handshake_check.status == HealthStatus::Warning {
        warnings.push(handshake_check.reason);
    }

    let final_outcome = if warnings.is_empty() {
        CheckOutcome::healthy("All checks passed")
    } else {
        CheckOutcome::warning(warnings.join("; "))
    };

    report(server, final_outcome)
}

fn check_sandbox_preflight(server: &Server) -> CheckOutcome {
    let sandbox_enabled = server.sandbox_enabled.unwrap_or(false);
    if !server.managed || !sandbox_enabled {
        return CheckOutcome::healthy("Sandbox preflight not required");
    }

    if server.sandbox_shim_ready.unwrap_or(false) {
        return CheckOutcome::healthy("Sandbox shim integrity verified");
    }

    let reason = server
        .sandbox_shim_issue
        .clone()
        .unwrap_or_else(|| "Sandbox shim missing or invalid".to_string());
    CheckOutcome::classified_failure(
        server,
        CheckPhase::SandboxPreflight,
        reason,
        None,
        None,
        false,
    )
}

fn report(server: &Server, outcome: CheckOutcome) -> ServerHealth {
    let (failure_type, failure_summary, failure_explanation, suggestion) =
        if let Some(classification) = outcome.classification {
            (
                Some(classification.failure_type),
                Some(classification.summary),
                Some(classification.explanation),
                Some(classification.suggestion),
            )
        } else {
            (None, None, None, None)
        };

    ServerHealth {
        name: server.name.clone(),
        client: server.client,
        command: server.command.clone(),
        status: outcome.status,
        reason: outcome.reason,
        failure_type,
        failure_summary,
        failure_explanation,
        suggestion,
        raw_stderr: outcome.raw_stderr,
    }
}

fn check_required_runtime(server: &Server) -> CheckOutcome {
    match infer_required_runtime(server) {
        Some(RequiredRuntime::Node) => {
            if resolve_executable("node").is_some() {
                CheckOutcome::healthy("Node runtime found on PATH")
            } else {
                CheckOutcome::classified_failure(
                    server,
                    CheckPhase::RuntimeCheck,
                    "Node runtime not found on PATH",
                    None,
                    None,
                    false,
                )
            }
        }
        Some(RequiredRuntime::Python) => {
            let candidates = ["python", "python3", "py"];
            let available = candidates
                .iter()
                .copied()
                .find(|candidate| resolve_executable(candidate).is_some());

            if let Some(runtime) = available {
                CheckOutcome::healthy(format!("Python runtime found on PATH ({runtime})"))
            } else {
                CheckOutcome::classified_failure(
                    server,
                    CheckPhase::RuntimeCheck,
                    "Python runtime not found on PATH",
                    None,
                    None,
                    false,
                )
            }
        }
        None => CheckOutcome::warning("Runtime could not be inferred as node/python"),
    }
}

fn infer_required_runtime(server: &Server) -> Option<RequiredRuntime> {
    let command = server.command.as_deref()?;
    let command_name = command_name(command).to_ascii_lowercase();

    if is_node_command(&command_name) {
        return Some(RequiredRuntime::Node);
    }

    if is_python_command(&command_name) {
        return Some(RequiredRuntime::Python);
    }

    let has_python_args = server
        .args
        .iter()
        .any(|arg| arg.to_ascii_lowercase().ends_with(".py"));
    if has_python_args {
        return Some(RequiredRuntime::Python);
    }

    let has_node_args = server.args.iter().any(|arg| {
        let lowered = arg.to_ascii_lowercase();
        lowered.ends_with(".js")
            || lowered.ends_with(".cjs")
            || lowered.ends_with(".mjs")
            || lowered.ends_with(".ts")
    });

    if has_node_args {
        return Some(RequiredRuntime::Node);
    }

    None
}

fn is_node_command(name: &str) -> bool {
    matches!(
        name,
        "node"
            | "node.exe"
            | "npm"
            | "npm.cmd"
            | "npx"
            | "npx.cmd"
            | "pnpm"
            | "pnpm.cmd"
            | "yarn"
            | "yarn.cmd"
            | "bun"
            | "bunx"
    )
}

fn is_python_command(name: &str) -> bool {
    matches!(
        name,
        "python" | "python.exe" | "python3" | "python3.exe" | "py" | "py.exe" | "uv" | "uvx"
    )
}

fn check_command_resolution(server: &Server) -> CheckOutcome {
    let Some(command) = server
        .command
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return CheckOutcome::classified_failure(
            server,
            CheckPhase::CommandResolution,
            "Command is missing in config",
            None,
            None,
            false,
        );
    };

    if resolve_executable(command).is_some() {
        CheckOutcome::healthy("Command resolves to an executable")
    } else {
        CheckOutcome::classified_failure(
            server,
            CheckPhase::CommandResolution,
            format!("Command '{command}' was not found as an executable"),
            None,
            None,
            false,
        )
    }
}

fn resolve_executable(command: &str) -> Option<PathBuf> {
    let candidate_path = Path::new(command);

    if has_path_component(command) {
        return is_executable(candidate_path).then(|| candidate_path.to_path_buf());
    }

    let path_var = env::var_os("PATH")?;

    #[cfg(windows)]
    let command_candidates = windows_command_candidates(command);
    #[cfg(not(windows))]
    let command_candidates = vec![command.to_string()];

    for base_dir in env::split_paths(&path_var) {
        for candidate in &command_candidates {
            let full_path = base_dir.join(candidate);
            if is_executable(&full_path) {
                return Some(full_path);
            }
        }
    }

    None
}

fn has_path_component(command: &str) -> bool {
    command.contains(std::path::MAIN_SEPARATOR) || command.contains('/')
}

#[cfg(windows)]
fn windows_command_candidates(command: &str) -> Vec<String> {
    if Path::new(command).extension().is_some() {
        return vec![command.to_string()];
    }

    let pathext = env::var_os("PATHEXT")
        .map(|value| value.to_string_lossy().to_string())
        .unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".to_string());

    let mut candidates = vec![command.to_string()];
    for extension in pathext.split(';').filter(|value| !value.trim().is_empty()) {
        candidates.push(format!("{command}{extension}"));
    }

    candidates
}

fn is_executable(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }

    #[cfg(unix)]
    {
        path.metadata()
            .map(|metadata| metadata.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }

    #[cfg(windows)]
    {
        true
    }
}

fn check_initialize_handshake(server: &Server) -> CheckOutcome {
    let Some(command) = server
        .command
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return CheckOutcome::classified_failure(
            server,
            CheckPhase::CommandResolution,
            "Cannot run initialize handshake without a command",
            None,
            None,
            false,
        );
    };

    let mut process = Command::new(command);
    process
        .args(&server.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(cwd) = server.cwd.as_deref() {
        process.current_dir(cwd);
    }

    process.envs(&server.env);

    let mut child = match process.spawn() {
        Ok(child) => child,
        Err(error) => {
            return CheckOutcome::classified_failure(
                server,
                CheckPhase::CommandResolution,
                format!("Failed to spawn command for handshake: {error}"),
                None,
                None,
                false,
            );
        }
    };

    let (stderr_sender, stderr_receiver) = mpsc::channel();
    if let Some(child_stderr) = child.stderr.take() {
        std::thread::spawn(move || {
            let mut buffered = BufReader::new(child_stderr);
            let mut content = String::new();
            let _ = buffered.read_to_string(&mut content);
            let _ = stderr_sender.send(content);
        });
    } else {
        let _ = stderr_sender.send(String::new());
    }

    let Some(mut child_stdin) = child.stdin.take() else {
        let exit_code = terminate_process(&mut child);
        let stderr = recv_stderr(stderr_receiver);
        return CheckOutcome::classified_failure(
            server,
            CheckPhase::Handshake,
            "Server process did not provide stdin for handshake",
            Some(stderr),
            exit_code,
            false,
        );
    };

    let message = match initialize_request_message() {
        Ok(message) => message,
        Err(error) => {
            let exit_code = terminate_process(&mut child);
            let stderr = recv_stderr(stderr_receiver);
            return CheckOutcome::classified_failure(
                server,
                CheckPhase::Handshake,
                error,
                Some(stderr),
                exit_code,
                false,
            );
        }
    };

    if let Err(error) = child_stdin.write_all(&message) {
        let exit_code = terminate_process(&mut child);
        let stderr = recv_stderr(stderr_receiver);
        return CheckOutcome::classified_failure(
            server,
            CheckPhase::Handshake,
            format!("Failed to write initialize request: {error}"),
            Some(stderr),
            exit_code,
            false,
        );
    }

    if let Err(error) = child_stdin.flush() {
        let exit_code = terminate_process(&mut child);
        let stderr = recv_stderr(stderr_receiver);
        return CheckOutcome::classified_failure(
            server,
            CheckPhase::Handshake,
            format!("Failed to flush initialize request: {error}"),
            Some(stderr),
            exit_code,
            false,
        );
    }

    drop(child_stdin);

    let Some(child_stdout) = child.stdout.take() else {
        let exit_code = terminate_process(&mut child);
        let stderr = recv_stderr(stderr_receiver);
        return CheckOutcome::classified_failure(
            server,
            CheckPhase::Handshake,
            "Server process did not provide stdout for handshake",
            Some(stderr),
            exit_code,
            false,
        );
    };

    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let result = read_json_rpc_response(child_stdout);
        let _ = sender.send(result);
    });

    let mut timed_out = false;
    let outcome = match receiver.recv_timeout(Duration::from_secs(5)) {
        Ok(Ok(response)) => interpret_initialize_response(response),
        Ok(Err(error)) => CheckOutcome::warning(error),
        Err(_) => {
            timed_out = true;
            CheckOutcome::warning("Timed out waiting for initialize handshake response")
        }
    };

    let exit_code = terminate_process(&mut child);
    let stderr = recv_stderr(stderr_receiver);

    if timed_out {
        return CheckOutcome::classified_failure(
            server,
            CheckPhase::Handshake,
            "Timed out waiting for initialize handshake response",
            Some(stderr),
            exit_code,
            true,
        );
    }

    if matches!(outcome.status, HealthStatus::Warning) {
        let warning_reason = outcome.reason.clone();
        let warning_text = warning_reason.to_ascii_lowercase();
        let likely_failure = warning_text.contains("exited without returning")
            || warning_text.contains("failed to read")
            || warning_text.contains("failed to parse json-rpc")
            || warning_text.contains("failed to read handshake payload");
        let classified_warning = CheckOutcome::classified_failure(
            server,
            CheckPhase::Handshake,
            warning_reason.clone(),
            Some(stderr.clone()),
            exit_code,
            false,
        );
        let detected_type = classified_warning
            .classification
            .as_ref()
            .map(|value| value.failure_type)
            .unwrap_or(HealthFailureType::Unknown);
        let should_promote = likely_failure || detected_type != HealthFailureType::Unknown;

        if should_promote {
            return classified_warning;
        }
    }

    outcome
}

fn initialize_request_message() -> Result<Vec<u8>, String> {
    let payload = serde_json::to_vec(&json!({
      "jsonrpc": "2.0",
      "id": 1,
      "method": "initialize",
      "params": {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {
          "name": "mcp-server-manager",
          "version": "0.1.0"
        }
      }
    }))
    .map_err(|error| format!("Failed to serialize initialize request: {error}"))?;

    let mut framed = format!("Content-Length: {}\r\n\r\n", payload.len()).into_bytes();
    framed.extend_from_slice(&payload);
    Ok(framed)
}

fn read_json_rpc_response<R: Read>(reader: R) -> Result<Value, String> {
    let mut buffered = BufReader::new(reader);
    let mut content_length: Option<usize> = None;

    loop {
        let mut line = String::new();
        let read = buffered
            .read_line(&mut line)
            .map_err(|error| format!("Failed to read handshake response: {error}"))?;

        if read == 0 {
            return Err("Server exited without returning initialize response".to_string());
        }

        let trimmed = line.trim_end_matches(['\r', '\n']);

        if trimmed.is_empty() {
            if let Some(length) = content_length {
                let mut payload = vec![0_u8; length];
                buffered
                    .read_exact(&mut payload)
                    .map_err(|error| format!("Failed to read handshake payload: {error}"))?;

                return serde_json::from_slice::<Value>(&payload)
                    .map_err(|error| format!("Failed to parse JSON-RPC payload: {error}"));
            }

            continue;
        }

        if trimmed.starts_with('{') {
            return serde_json::from_str::<Value>(trimmed).map_err(|error| {
                format!("Failed to parse line-delimited JSON-RPC response: {error}")
            });
        }

        if let Some((header_name, header_value)) = trimmed.split_once(':') {
            if header_name.trim().eq_ignore_ascii_case("content-length") {
                let parsed = header_value
                    .trim()
                    .parse::<usize>()
                    .map_err(|error| format!("Invalid Content-Length header: {error}"))?;
                content_length = Some(parsed);
            }
        }
    }
}

fn interpret_initialize_response(response: Value) -> CheckOutcome {
    let id = response.get("id");
    let valid_id = matches!(id, Some(Value::Number(number)) if number.as_i64() == Some(1))
        || matches!(id, Some(Value::String(value)) if value == "1");

    if !valid_id {
        return CheckOutcome::warning("Initialize response returned unexpected request id");
    }

    if response.get("result").is_some() {
        return CheckOutcome::healthy("Initialize handshake succeeded");
    }

    if let Some(error_message) = response
        .get("error")
        .and_then(|error| error.get("message"))
        .and_then(Value::as_str)
    {
        return CheckOutcome::warning(format!(
            "Initialize responded with error: {}",
            shorten(error_message)
        ));
    }

    CheckOutcome::warning("Initialize response did not include result or error")
}

fn shorten(text: &str) -> String {
    const LIMIT: usize = 120;
    if text.chars().count() <= LIMIT {
        return text.to_string();
    }

    let shortened: String = text.chars().take(LIMIT).collect();
    format!("{shortened}...")
}

fn sanitize_stderr(stderr: String) -> String {
    stderr
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn recv_stderr(receiver: mpsc::Receiver<String>) -> String {
    receiver
        .recv_timeout(Duration::from_millis(300))
        .unwrap_or_default()
}

fn command_name(command: &str) -> String {
    Path::new(command)
        .file_name()
        .map(|value| value.to_string_lossy().to_string())
        .unwrap_or_else(|| command.to_string())
}

fn terminate_process(child: &mut Child) -> Option<i32> {
    let _ = child.kill();
    child.wait().ok().and_then(|status| status.code())
}
