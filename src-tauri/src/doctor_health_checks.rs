use crate::backend_error::BackendResult;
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
}

#[derive(Debug)]
struct CheckOutcome {
  status: HealthStatus,
  reason: String,
}

impl CheckOutcome {
  fn healthy(reason: impl Into<String>) -> Self {
    Self {
      status: HealthStatus::Healthy,
      reason: reason.into(),
    }
  }

  fn warning(reason: impl Into<String>) -> Self {
    Self {
      status: HealthStatus::Warning,
      reason: reason.into(),
    }
  }

  fn failed(reason: impl Into<String>) -> Self {
    Self {
      status: HealthStatus::Failed,
      reason: reason.into(),
    }
  }
}

enum RequiredRuntime {
  Node,
  Python,
}

pub fn run_doctor_health_checks() -> BackendResult<Vec<ServerHealth>> {
  let servers = mcp_config_reader::read_servers_from_known_paths()?;
  Ok(servers
    .iter()
    .map(run_health_check_for_server)
    .collect::<Vec<_>>())
}

fn run_health_check_for_server(server: &Server) -> ServerHealth {
  let runtime_check = check_required_runtime(server);
  let command_check = check_command_resolution(server);

  let handshake_check = if command_check.status == HealthStatus::Failed {
    None
  } else {
    Some(check_initialize_handshake(server))
  };

  if runtime_check.status == HealthStatus::Failed {
    return report(server, HealthStatus::Failed, runtime_check.reason);
  }

  if command_check.status == HealthStatus::Failed {
    return report(server, HealthStatus::Failed, command_check.reason);
  }

  if let Some(check) = &handshake_check {
    if check.status == HealthStatus::Failed {
      return report(server, HealthStatus::Failed, check.reason.clone());
    }
  }

  let mut warnings = Vec::new();

  if runtime_check.status == HealthStatus::Warning {
    warnings.push(runtime_check.reason);
  }

  if command_check.status == HealthStatus::Warning {
    warnings.push(command_check.reason);
  }

  if let Some(check) = handshake_check {
    if check.status == HealthStatus::Warning {
      warnings.push(check.reason);
    }
  }

  if warnings.is_empty() {
    report(server, HealthStatus::Healthy, "All checks passed")
  } else {
    report(server, HealthStatus::Warning, warnings.join("; "))
  }
}

fn report(server: &Server, status: HealthStatus, reason: impl Into<String>) -> ServerHealth {
  ServerHealth {
    name: server.name.clone(),
    client: server.client,
    command: server.command.clone(),
    status,
    reason: reason.into(),
  }
}

fn check_required_runtime(server: &Server) -> CheckOutcome {
  match infer_required_runtime(server) {
    Some(RequiredRuntime::Node) => {
      if resolve_executable("node").is_some() {
        CheckOutcome::healthy("Node runtime found on PATH")
      } else {
        CheckOutcome::failed("Node runtime not found on PATH")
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
        CheckOutcome::failed("Python runtime not found on PATH")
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
    "node" | "node.exe" | "npm" | "npm.cmd" | "npx" | "npx.cmd" | "pnpm" | "pnpm.cmd" | "yarn"
      | "yarn.cmd" | "bun" | "bunx"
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
    return CheckOutcome::failed("Command is missing in config");
  };

  if resolve_executable(command).is_some() {
    CheckOutcome::healthy("Command resolves to an executable")
  } else {
    CheckOutcome::failed(format!("Command '{command}' was not found as an executable"))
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
    path
      .metadata()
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
    return CheckOutcome::failed("Cannot run initialize handshake without a command");
  };

  let mut process = Command::new(command);
  process
    .args(&server.args)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());

  if let Some(cwd) = server.cwd.as_deref() {
    process.current_dir(cwd);
  }

  process.envs(&server.env);

  let mut child = match process.spawn() {
    Ok(child) => child,
    Err(error) => {
      return CheckOutcome::failed(format!("Failed to spawn command for handshake: {error}"));
    }
  };

  let Some(mut child_stdin) = child.stdin.take() else {
    terminate_process(&mut child);
    return CheckOutcome::failed("Server process did not provide stdin for handshake");
  };

  let message = match initialize_request_message() {
    Ok(message) => message,
    Err(error) => {
      terminate_process(&mut child);
      return CheckOutcome::failed(error);
    }
  };

  if let Err(error) = child_stdin.write_all(&message) {
    terminate_process(&mut child);
    return CheckOutcome::failed(format!("Failed to write initialize request: {error}"));
  }

  if let Err(error) = child_stdin.flush() {
    terminate_process(&mut child);
    return CheckOutcome::failed(format!("Failed to flush initialize request: {error}"));
  }

  drop(child_stdin);

  let Some(child_stdout) = child.stdout.take() else {
    terminate_process(&mut child);
    return CheckOutcome::failed("Server process did not provide stdout for handshake");
  };

  let (sender, receiver) = mpsc::channel();
  std::thread::spawn(move || {
    let result = read_json_rpc_response(child_stdout);
    let _ = sender.send(result);
  });

  let outcome = match receiver.recv_timeout(Duration::from_secs(5)) {
    Ok(Ok(response)) => interpret_initialize_response(response),
    Ok(Err(error)) => CheckOutcome::failed(error),
    Err(_) => CheckOutcome::failed("Timed out waiting for initialize handshake response"),
  };

  terminate_process(&mut child);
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
      return serde_json::from_str::<Value>(trimmed)
        .map_err(|error| format!("Failed to parse line-delimited JSON-RPC response: {error}"));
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

fn command_name(command: &str) -> String {
  Path::new(command)
    .file_name()
    .map(|value| value.to_string_lossy().to_string())
    .unwrap_or_else(|| command.to_string())
}

fn terminate_process(child: &mut Child) {
  let _ = child.kill();
  let _ = child.wait();
}
