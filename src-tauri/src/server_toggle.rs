use crate::{
  backend_error::{BackendError, BackendResult, ErrorCode},
  mcp_config_reader::{self, Client, Server},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{
  collections::HashMap,
  env, fs,
  path::{Path, PathBuf},
};

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManagerState {
  #[serde(default)]
  disabled_servers: Vec<Server>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RawServer {
  command: Option<String>,
  #[serde(default)]
  args: Vec<String>,
  #[serde(default)]
  env: HashMap<String, String>,
  #[serde(default)]
  cwd: Option<String>,
}

pub fn disable_server(client: Client, name: String) -> BackendResult<String> {
  let config_path = mcp_config_reader::find_existing_config_path(client)
    .ok_or_else(|| missing_config_error(client))?;

  let mut config = read_config_json(&config_path, client)?;
  let servers = server_map_mut(&mut config, false, client, &config_path)?;

  let removed_value = servers.remove(&name).ok_or_else(|| {
    BackendError::new(
      ErrorCode::NotFound,
      format!("Server '{}' was not found in {}", name, config_path.display()),
    )
    .with_client(client.as_code().to_string())
    .with_server_name(name.clone())
    .with_path(config_path.to_string_lossy().to_string())
  })?;

  let raw_server: RawServer = serde_json::from_value(removed_value).map_err(|error| {
    BackendError::new(
      ErrorCode::MalformedJson,
      format!(
        "Failed to parse removed server '{}' from {}: {}",
        name,
        config_path.display(),
        error
      ),
    )
    .with_client(client.as_code().to_string())
    .with_server_name(name.clone())
    .with_path(config_path.to_string_lossy().to_string())
  })?;

  let server = Server {
    name: name.clone(),
    client,
    command: raw_server.command,
    args: raw_server.args,
    env: raw_server.env,
    cwd: raw_server.cwd,
    config_path: config_path.to_string_lossy().to_string(),
  };

  let mut state = read_manager_state()?;
  state
    .disabled_servers
    .retain(|entry| !(entry.client == client && entry.name == name));
  state.disabled_servers.push(server);
  write_config_json(&config_path, &config)?;
  write_manager_state(&state)?;

  Ok(format!(
    "Disabled server '{}' for {}",
    name,
    client.as_label()
  ))
}

pub fn enable_server(client: Client, name: String) -> BackendResult<String> {
  let mut state = read_manager_state()?;
  let disabled_index = state
    .disabled_servers
    .iter()
    .position(|entry| entry.client == client && entry.name == name)
    .ok_or_else(|| {
      BackendError::new(
        ErrorCode::NotFound,
        format!(
          "Server '{}' is not present in disabled state for {}",
          name,
          client.as_label()
        ),
      )
      .with_client(client.as_code().to_string())
      .with_server_name(name.clone())
    })?;

  let server = state.disabled_servers.remove(disabled_index);
  let config_path = resolve_enable_config_path(&server)?;
  let mut config = read_config_json_or_default(&config_path, client)?;
  let servers = server_map_mut(&mut config, true, client, &config_path)?;

  let raw_server = RawServer {
    command: server.command.clone(),
    args: server.args.clone(),
    env: server.env.clone(),
    cwd: server.cwd.clone(),
  };

  if raw_server
    .command
    .as_deref()
    .map(str::trim)
    .is_none_or(|value| value.is_empty())
  {
    return Err(
      BackendError::new(
        ErrorCode::EmptyCommand,
        format!("Cannot enable server '{}': command is empty", server.name),
      )
      .with_client(client.as_code().to_string())
      .with_server_name(server.name),
    );
  }

  let raw_server_value = serde_json::to_value(raw_server).map_err(|error| {
    BackendError::new(
      ErrorCode::State,
      format!("Failed to serialize server '{}': {}", name, error),
    )
    .with_client(client.as_code().to_string())
    .with_server_name(name.clone())
  })?;

  servers.insert(name.clone(), raw_server_value);

  write_config_json(&config_path, &config)?;
  write_manager_state(&state)?;

  Ok(format!("Enabled server '{}' for {}", name, client.as_label()))
}

pub fn remove_server(client: Client, name: String, confirmed: bool) -> BackendResult<String> {
  if !confirmed {
    return Err(
      BackendError::new(
        ErrorCode::Validation,
        "Remove operation requires confirmation. Re-run with confirmed=true to proceed.",
      )
      .with_client(client.as_code().to_string())
      .with_server_name(name),
    );
  }

  let mut removed_from_config = false;

  if let Some(config_path) = mcp_config_reader::find_existing_config_path(client) {
    let mut config = read_config_json(&config_path, client)?;
    if let Some(servers) = server_map_mut_optional(&mut config, client, &config_path)? {
      if servers.remove(&name).is_some() {
        write_config_json(&config_path, &config)?;
        removed_from_config = true;
      }
    }
  }

  let mut state = read_manager_state()?;
  let before = state.disabled_servers.len();
  state
    .disabled_servers
    .retain(|entry| !(entry.client == client && entry.name == name));
  let removed_from_state = before.saturating_sub(state.disabled_servers.len());

  if removed_from_state > 0 {
    write_manager_state(&state)?;
  }

  if !removed_from_config && removed_from_state == 0 {
    return Err(
      BackendError::new(
        ErrorCode::NotFound,
        format!(
          "Server '{}' was not found in {} config or manager state",
          name,
          client.as_label()
        ),
      )
      .with_client(client.as_code().to_string())
      .with_server_name(name),
    );
  }

  let config_status = if removed_from_config {
    "deleted from config"
  } else {
    "not present in config"
  };

  Ok(format!(
    "Removed server '{}' for {} ({config_status}; removed {} state entr{})",
    name,
    client.as_label(),
    removed_from_state,
    if removed_from_state == 1 { "y" } else { "ies" }
  ))
}

pub fn add_server(
  client: Client,
  name: String,
  command: String,
  args: Vec<String>,
) -> BackendResult<String> {
  if name.trim().is_empty() {
    return Err(
      BackendError::new(ErrorCode::Validation, "Server name must not be empty")
        .with_client(client.as_code().to_string()),
    );
  }

  if command.trim().is_empty() {
    return Err(
      BackendError::new(ErrorCode::EmptyCommand, "Command must not be empty")
        .with_client(client.as_code().to_string())
        .with_server_name(name.clone()),
    );
  }

  let config_path = mcp_config_reader::find_existing_config_path(client)
    .or_else(|| mcp_config_reader::default_config_path(client))
    .ok_or_else(|| missing_config_error(client))?;

  let mut config = read_config_json_or_default(&config_path, client)?;
  let servers = server_map_mut(&mut config, true, client, &config_path)?;

  if servers.contains_key(&name) {
    return Err(
      BackendError::new(
        ErrorCode::Validation,
        format!("Server '{}' already exists in {}", name, config_path.display()),
      )
      .with_client(client.as_code().to_string())
      .with_server_name(name)
      .with_path(config_path.to_string_lossy().to_string()),
    );
  }

  let raw_server_value = json!({
    "command": command.trim(),
    "args": args,
  });
  servers.insert(name.clone(), raw_server_value);
  write_config_json(&config_path, &config)?;

  let mut state = read_manager_state()?;
  let before = state.disabled_servers.len();
  state
    .disabled_servers
    .retain(|entry| !(entry.client == client && entry.name == name));
  if before != state.disabled_servers.len() {
    write_manager_state(&state)?;
  }

  Ok(format!("Added server '{}' to {} config", name, client.as_label()))
}

fn resolve_enable_config_path(server: &Server) -> BackendResult<PathBuf> {
  if !server.config_path.trim().is_empty() {
    return Ok(PathBuf::from(&server.config_path));
  }

  mcp_config_reader::default_config_path(server.client).ok_or_else(|| {
    BackendError::new(
      ErrorCode::MissingConfigFile,
      format!(
        "Unable to resolve config path for {} while enabling '{}'",
        server.client.as_label(),
        server.name
      ),
    )
    .with_client(server.client.as_code().to_string())
    .with_server_name(server.name.clone())
  })
}

fn read_config_json(path: &Path, client: Client) -> BackendResult<Value> {
  let content = fs::read_to_string(path)
    .map_err(|error| BackendError::io_error("read config", path, &error).with_client(client.as_code().to_string()))?;

  serde_json::from_str(&content).map_err(|error| {
    BackendError::new(
      ErrorCode::MalformedJson,
      format!("Failed to parse config {}: {}", path.display(), error),
    )
    .with_client(client.as_code().to_string())
    .with_path(path.to_string_lossy().to_string())
  })
}

fn read_config_json_or_default(path: &Path, client: Client) -> BackendResult<Value> {
  if !path.exists() {
    return Ok(Value::Object(Map::new()));
  }

  read_config_json(path, client)
}

fn write_config_json(path: &Path, value: &Value) -> BackendResult<()> {
  if let Some(parent) = path.parent() {
    fs::create_dir_all(parent)
      .map_err(|error| BackendError::io_error("create config directory", parent, &error))?;
  }

  let serialized = serde_json::to_string_pretty(value).map_err(|error| {
    BackendError::new(
      ErrorCode::State,
      format!("Failed to serialize config JSON: {}", error),
    )
    .with_path(path.to_string_lossy().to_string())
  })?;

  fs::write(path, format!("{serialized}\n"))
    .map_err(|error| BackendError::io_error("write config", path, &error))
}

fn server_map_mut<'a>(
  root: &'a mut Value,
  create_if_missing: bool,
  client: Client,
  path: &Path,
) -> BackendResult<&'a mut Map<String, Value>> {
  let object = root.as_object_mut().ok_or_else(|| {
    BackendError::new(ErrorCode::MalformedJson, "Config root must be a JSON object")
      .with_client(client.as_code().to_string())
      .with_path(path.to_string_lossy().to_string())
  })?;

  for key in ["mcpServers", "mcp_servers", "servers"] {
    if object.contains_key(key) {
      return object
        .get_mut(key)
        .and_then(Value::as_object_mut)
        .ok_or_else(|| {
          BackendError::new(
            ErrorCode::MalformedJson,
            format!("Config field '{key}' must be an object"),
          )
          .with_client(client.as_code().to_string())
          .with_path(path.to_string_lossy().to_string())
        });
    }
  }

  if !create_if_missing {
    return Err(
      BackendError::new(
        ErrorCode::MalformedJson,
        "Config does not contain an MCP server map",
      )
      .with_client(client.as_code().to_string())
      .with_path(path.to_string_lossy().to_string()),
    );
  }

  object.insert("mcpServers".to_string(), Value::Object(Map::new()));
  object
    .get_mut("mcpServers")
    .and_then(Value::as_object_mut)
    .ok_or_else(|| {
      BackendError::new(ErrorCode::State, "Failed to create mcpServers map")
        .with_client(client.as_code().to_string())
        .with_path(path.to_string_lossy().to_string())
    })
}

fn server_map_mut_optional<'a>(
  root: &'a mut Value,
  client: Client,
  path: &Path,
) -> BackendResult<Option<&'a mut Map<String, Value>>> {
  let object = root.as_object_mut().ok_or_else(|| {
    BackendError::new(ErrorCode::MalformedJson, "Config root must be a JSON object")
      .with_client(client.as_code().to_string())
      .with_path(path.to_string_lossy().to_string())
  })?;

  for key in ["mcpServers", "mcp_servers", "servers"] {
    if object.contains_key(key) {
      let map = object
        .get_mut(key)
        .and_then(Value::as_object_mut)
        .ok_or_else(|| {
          BackendError::new(
            ErrorCode::MalformedJson,
            format!("Config field '{key}' must be an object"),
          )
          .with_client(client.as_code().to_string())
          .with_path(path.to_string_lossy().to_string())
        })?;
      return Ok(Some(map));
    }
  }

  Ok(None)
}

fn read_manager_state() -> BackendResult<ManagerState> {
  let path = manager_state_path()?;
  if !path.exists() {
    return Ok(ManagerState::default());
  }

  let content = fs::read_to_string(&path)
    .map_err(|error| BackendError::io_error("read manager state", &path, &error))?;

  if content.trim().is_empty() {
    return Ok(ManagerState::default());
  }

  serde_json::from_str(&content).map_err(|error| {
    BackendError::new(
      ErrorCode::MalformedJson,
      format!("Failed to parse manager state {}: {}", path.display(), error),
    )
    .with_path(path.to_string_lossy().to_string())
  })
}

fn write_manager_state(state: &ManagerState) -> BackendResult<()> {
  let path = manager_state_path()?;
  if let Some(parent) = path.parent() {
    fs::create_dir_all(parent)
      .map_err(|error| BackendError::io_error("create manager state directory", parent, &error))?;
  }

  let serialized = serde_json::to_string_pretty(state).map_err(|error| {
    BackendError::new(
      ErrorCode::State,
      format!("Failed to serialize manager state: {}", error),
    )
    .with_path(path.to_string_lossy().to_string())
  })?;

  fs::write(&path, format!("{serialized}\n"))
    .map_err(|error| BackendError::io_error("write manager state", &path, &error))
}

fn manager_state_path() -> BackendResult<PathBuf> {
  home_dir()
    .map(|home| home.join(".mcp-manager").join("state.json"))
    .ok_or_else(|| {
      BackendError::new(
        ErrorCode::State,
        "Unable to determine home directory for manager state",
      )
    })
}

fn home_dir() -> Option<PathBuf> {
  env::var_os("HOME")
    .map(PathBuf::from)
    .or_else(|| env::var_os("USERPROFILE").map(PathBuf::from))
}

fn missing_config_error(client: Client) -> BackendError {
  let mut error = BackendError::new(
    ErrorCode::MissingConfigFile,
    format!("No config file found for {}", client.as_label()),
  )
  .with_client(client.as_code().to_string());

  if let Some(default_path) = mcp_config_reader::default_config_path(client) {
    error = error.with_path(default_path.to_string_lossy().to_string());
  }

  error
}
