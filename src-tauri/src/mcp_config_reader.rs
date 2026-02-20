use crate::backend_error::{BackendError, BackendResult, ErrorCode};
use serde::{Deserialize, Serialize};
use std::{
  collections::HashMap,
  env,
  fs,
  path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Server {
  pub name: String,
  pub client: Client,
  pub command: Option<String>,
  pub args: Vec<String>,
  pub env: HashMap<String, String>,
  pub cwd: Option<String>,
  pub config_path: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Client {
  ClaudeDesktop,
  Cursor,
}

impl Client {
  pub fn as_label(self) -> &'static str {
    match self {
      Self::ClaudeDesktop => "Claude Desktop",
      Self::Cursor => "Cursor",
    }
  }

  pub fn as_code(self) -> &'static str {
    match self {
      Self::ClaudeDesktop => "claudeDesktop",
      Self::Cursor => "cursor",
    }
  }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InventoryResponse {
  pub servers: Vec<Server>,
  pub errors: Vec<BackendError>,
}

#[derive(Debug, Default, Deserialize)]
struct RawConfig {
  #[serde(default, rename = "mcpServers", alias = "mcp_servers", alias = "servers")]
  mcp_servers: HashMap<String, RawServer>,
}

#[derive(Debug, Default, Deserialize)]
struct RawServer {
  command: Option<String>,
  #[serde(default)]
  args: Vec<String>,
  #[serde(default)]
  env: HashMap<String, String>,
  #[serde(default)]
  cwd: Option<String>,
}

pub fn read_servers_from_known_paths() -> BackendResult<Vec<Server>> {
  let inventory = read_inventory();
  if let Some(error) = inventory
    .errors
    .iter()
    .find(|error| !matches!(error.code, ErrorCode::MissingConfigFile | ErrorCode::EmptyCommand))
  {
    return Err(error.clone());
  }

  Ok(inventory.servers)
}

pub fn read_inventory() -> InventoryResponse {
  let mut all_servers = Vec::new();
  let mut errors = Vec::new();

  for client in [Client::ClaudeDesktop, Client::Cursor] {
    let (mut servers, mut client_errors) = read_client_servers_with_errors(client);
    all_servers.append(&mut servers);
    errors.append(&mut client_errors);
  }

  InventoryResponse {
    servers: all_servers,
    errors,
  }
}

pub fn find_existing_config_path(client: Client) -> Option<PathBuf> {
  config_path_candidates(client)
    .into_iter()
    .find(|path| path.exists())
}

pub fn default_config_path(client: Client) -> Option<PathBuf> {
  config_path_candidates(client).into_iter().next()
}

fn read_client_servers_with_errors(client: Client) -> (Vec<Server>, Vec<BackendError>) {
  let candidates = config_path_candidates(client);
  let Some(path) = candidates.iter().find(|path| path.exists()) else {
    let mut error = BackendError::new(
      ErrorCode::MissingConfigFile,
      format!("No config file found for {}", client.as_label()),
    )
    .with_client(client.as_code().to_string());

    if let Some(default_path) = candidates.first() {
      error = error.with_path(default_path.to_string_lossy().to_string());
    }

    return (Vec::new(), vec![error]);
  };

  parse_server_file(path, client)
}

fn parse_server_file(path: &Path, client: Client) -> (Vec<Server>, Vec<BackendError>) {
  let file_contents = match fs::read_to_string(path) {
    Ok(content) => content,
    Err(error) => {
      let backend_error = BackendError::io_error("read config", path, &error)
        .with_client(client.as_code().to_string());
      return (Vec::new(), vec![backend_error]);
    }
  };

  let raw_config: RawConfig = match serde_json::from_str(&file_contents) {
    Ok(parsed) => parsed,
    Err(error) => {
      let backend_error = BackendError::new(
        ErrorCode::MalformedJson,
        format!(
          "Failed to parse {} config at {}: {}",
          client.as_label(),
          path.display(),
          error
        ),
      )
      .with_client(client.as_code().to_string())
      .with_path(path.to_string_lossy().to_string());

      return (Vec::new(), vec![backend_error]);
    }
  };

  let config_path = path.to_string_lossy().to_string();
  let mut servers = Vec::new();
  let mut errors = Vec::new();

  for (name, raw_server) in raw_config.mcp_servers {
    if raw_server
      .command
      .as_deref()
      .map(str::trim)
      .is_none_or(|value| value.is_empty())
    {
      errors.push(
        BackendError::new(
          ErrorCode::EmptyCommand,
          format!(
            "Server '{}' in {} has an empty command field",
            name,
            client.as_label()
          ),
        )
        .with_client(client.as_code().to_string())
        .with_server_name(name.clone())
        .with_path(config_path.clone()),
      );
    }

    servers.push(Server {
      name,
      client,
      command: raw_server.command,
      args: raw_server.args,
      env: raw_server.env,
      cwd: raw_server.cwd,
      config_path: config_path.clone(),
    });
  }

  (servers, errors)
}

fn config_path_candidates(client: Client) -> Vec<PathBuf> {
  match client {
    Client::ClaudeDesktop => claude_path_candidates(),
    Client::Cursor => cursor_path_candidates(),
  }
}

fn home_dir() -> Option<PathBuf> {
  env::var_os("HOME")
    .map(PathBuf::from)
    .or_else(|| env::var_os("USERPROFILE").map(PathBuf::from))
}

#[cfg(target_os = "macos")]
fn claude_path_candidates() -> Vec<PathBuf> {
  home_dir()
    .map(|home| {
      home
        .join("Library")
        .join("Application Support")
        .join("Claude")
        .join("claude_desktop_config.json")
    })
    .into_iter()
    .collect()
}

#[cfg(target_os = "windows")]
fn claude_path_candidates() -> Vec<PathBuf> {
  env::var_os("APPDATA")
    .map(|appdata| {
      PathBuf::from(appdata)
        .join("Claude")
        .join("claude_desktop_config.json")
    })
    .into_iter()
    .collect()
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn claude_path_candidates() -> Vec<PathBuf> {
  Vec::new()
}

#[cfg(target_os = "macos")]
fn cursor_path_candidates() -> Vec<PathBuf> {
  home_dir()
    .map(|home| home.join(".cursor").join("mcp.json"))
    .into_iter()
    .collect()
}

#[cfg(target_os = "windows")]
fn cursor_path_candidates() -> Vec<PathBuf> {
  let mut paths = Vec::new();

  if let Some(home) = home_dir() {
    paths.push(home.join(".cursor").join("mcp.json"));
  }

  if let Some(appdata) = env::var_os("APPDATA") {
    paths.push(PathBuf::from(appdata).join("Cursor").join("mcp.json"));
  }

  paths
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn cursor_path_candidates() -> Vec<PathBuf> {
  Vec::new()
}
