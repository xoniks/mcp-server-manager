use crate::backend_error::{BackendError, BackendResult, ErrorCode};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    env, fs,
    path::{Path, PathBuf},
};
use toml::Value as TomlValue;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Server {
    pub name: String,
    pub client: Client,
    #[serde(default)]
    pub managed: bool,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub cwd: Option<String>,
    pub config_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_violation_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_max_severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_shim_ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_shim_issue: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Client {
    ClaudeDesktop,
    Cursor,
    Codex,
}

impl Client {
    pub fn as_label(self) -> &'static str {
        match self {
            Self::ClaudeDesktop => "Claude Desktop",
            Self::Cursor => "Cursor",
            Self::Codex => "OpenAI Codex",
        }
    }

    pub fn as_code(self) -> &'static str {
        match self {
            Self::ClaudeDesktop => "claudeDesktop",
            Self::Cursor => "cursor",
            Self::Codex => "codex",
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
    #[serde(
        default,
        rename = "mcpServers",
        alias = "mcp_servers",
        alias = "servers"
    )]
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

#[allow(dead_code)]
pub fn read_servers_from_known_paths() -> BackendResult<Vec<Server>> {
    let inventory = read_inventory();
    if let Some(error) = inventory.errors.iter().find(|error| {
        !matches!(
            error.code,
            ErrorCode::MissingConfigFile | ErrorCode::EmptyCommand
        )
    }) {
        return Err(error.clone());
    }

    Ok(inventory.servers)
}

pub fn read_inventory() -> InventoryResponse {
    let mut all_servers = Vec::new();
    let mut errors = Vec::new();

    for client in [Client::ClaudeDesktop, Client::Cursor, Client::Codex] {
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

    match client {
        Client::ClaudeDesktop | Client::Cursor => parse_json_server_file(path, client),
        Client::Codex => parse_codex_server_file(path, client),
    }
}

fn parse_json_server_file(path: &Path, client: Client) -> (Vec<Server>, Vec<BackendError>) {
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
            managed: false,
            command: raw_server.command,
            args: raw_server.args,
            env: raw_server.env,
            cwd: raw_server.cwd,
            config_path: config_path.clone(),
            risk_level: None,
            network_enabled: None,
            filesystem_scope: None,
            policy_violation_count: None,
            policy_max_severity: None,
            sandbox_enabled: None,
            sandbox_shim_ready: None,
            sandbox_shim_issue: None,
        });
    }

    (servers, errors)
}

fn parse_codex_server_file(path: &Path, client: Client) -> (Vec<Server>, Vec<BackendError>) {
    let file_contents = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) => {
            let backend_error = BackendError::io_error("read config", path, &error)
                .with_client(client.as_code().to_string());
            return (Vec::new(), vec![backend_error]);
        }
    };

    let parsed: TomlValue = match toml::from_str(&file_contents) {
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

    let Some(root) = parsed.as_table() else {
        let backend_error = BackendError::new(
            ErrorCode::Validation,
            format!(
                "{} config at {} must be a TOML table",
                client.as_label(),
                path.display()
            ),
        )
        .with_client(client.as_code().to_string())
        .with_path(path.to_string_lossy().to_string());
        return (Vec::new(), vec![backend_error]);
    };

    let config_path = path.to_string_lossy().to_string();
    let mut servers = Vec::new();
    let mut errors = Vec::new();

    let codex_servers = root
        .get("mcp_servers")
        .and_then(TomlValue::as_table)
        .cloned()
        .unwrap_or_default();

    for (name, raw_entry) in codex_servers {
        let Some(server_table) = raw_entry.as_table() else {
            errors.push(
                BackendError::new(
                    ErrorCode::Validation,
                    format!(
                        "Server '{}' in {} must be a TOML table",
                        name,
                        client.as_label()
                    ),
                )
                .with_client(client.as_code().to_string())
                .with_server_name(name)
                .with_path(config_path.clone()),
            );
            continue;
        };

        let enabled = server_table
            .get("enabled")
            .and_then(TomlValue::as_bool)
            .unwrap_or(true);
        if !enabled {
            continue;
        }

        if server_table.get("url").is_some() && server_table.get("command").is_none() {
            errors.push(
                BackendError::new(
                    ErrorCode::Validation,
                    format!(
                        "Remote MCP server '{}' in Codex config is not managed yet (url-based entries are skipped)",
                        name
                    ),
                )
                .with_client(client.as_code().to_string())
                .with_server_name(name)
                .with_path(config_path.clone()),
            );
            continue;
        }

        let command = server_table
            .get("command")
            .and_then(TomlValue::as_str)
            .map(str::to_string);
        let args = server_table
            .get("args")
            .and_then(TomlValue::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(TomlValue::as_str)
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let env = server_table
            .get("env")
            .and_then(TomlValue::as_table)
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(|(key, value)| {
                        value.as_str().map(|text| (key.clone(), text.to_string()))
                    })
                    .collect::<HashMap<_, _>>()
            })
            .unwrap_or_default();
        let cwd = server_table
            .get("cwd")
            .and_then(TomlValue::as_str)
            .map(str::to_string);

        if command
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
            managed: false,
            command,
            args,
            env,
            cwd,
            config_path: config_path.clone(),
            risk_level: None,
            network_enabled: None,
            filesystem_scope: None,
            policy_violation_count: None,
            policy_max_severity: None,
            sandbox_enabled: None,
            sandbox_shim_ready: None,
            sandbox_shim_issue: None,
        });
    }

    (servers, errors)
}

fn config_path_candidates(client: Client) -> Vec<PathBuf> {
    match client {
        Client::ClaudeDesktop => claude_path_candidates(),
        Client::Cursor => cursor_path_candidates(),
        Client::Codex => codex_path_candidates(),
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
            home.join("Library")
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
    let mut paths = Vec::new();

    if let Some(xdg_config_home) = env::var_os("XDG_CONFIG_HOME") {
        paths.push(
            PathBuf::from(xdg_config_home)
                .join("Claude")
                .join("claude_desktop_config.json"),
        );
    }

    if let Some(home) = home_dir() {
        paths.push(
            home.join(".config")
                .join("Claude")
                .join("claude_desktop_config.json"),
        );
    }

    paths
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
    let mut paths = Vec::new();

    if let Some(home) = home_dir() {
        paths.push(home.join(".cursor").join("mcp.json"));
        paths.push(home.join(".config").join("Cursor").join("mcp.json"));
        paths.push(home.join(".config").join("cursor").join("mcp.json"));
    }

    if let Some(xdg_config_home) = env::var_os("XDG_CONFIG_HOME") {
        paths.push(
            PathBuf::from(&xdg_config_home)
                .join("Cursor")
                .join("mcp.json"),
        );
        paths.push(
            PathBuf::from(xdg_config_home)
                .join("cursor")
                .join("mcp.json"),
        );
    }

    paths
}

fn codex_path_candidates() -> Vec<PathBuf> {
    home_dir()
        .map(|home| home.join(".codex").join("config.toml"))
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_path(suffix: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!("mcp-server-manager-reader-{nonce}.{suffix}"))
    }

    #[test]
    fn codex_parser_reads_stdio_servers_and_skips_remote_entries() {
        let path = unique_temp_path("toml");
        fs::write(
            &path,
            r#"[mcp_servers.local_stdio]
command = "npx"
args = ["@modelcontextprotocol/server-filesystem", "/tmp"]
cwd = "/tmp"

[mcp_servers.remote_only]
url = "https://example.com/mcp"
"#,
        )
        .expect("failed to write codex fixture");

        let (servers, errors) = parse_codex_server_file(&path, Client::Codex);
        assert_eq!(
            servers.len(),
            1,
            "only local stdio server should be imported"
        );
        assert_eq!(servers[0].name, "local_stdio");
        assert_eq!(servers[0].command.as_deref(), Some("npx"));
        assert!(
            errors.iter().any(|error| {
                error.server_name.as_deref() == Some("remote_only")
                    && matches!(error.code, ErrorCode::Validation)
            }),
            "remote-only entry should produce a validation warning"
        );

        let _ = fs::remove_file(path);
    }
}
