use crate::{
    backend_error::{BackendError, BackendResult, ErrorCode},
    manifest_store::{self, Manifest, ManifestServerStatus},
    mcp_config_reader::{self, Client},
    sandbox_shim,
};
use log::warn;
use serde_json::{Map, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};
use toml::{map::Map as TomlMap, Value as TomlValue};

#[derive(Debug, Clone)]
struct RenderedServerConfig {
    name: String,
    command: String,
    args: Vec<String>,
    env: std::collections::HashMap<String, String>,
    cwd: Option<String>,
}

pub fn sync_client_configs_from_manifest(manifest: &Manifest) -> BackendResult<()> {
    for client in [Client::ClaudeDesktop, Client::Cursor, Client::Codex] {
        sync_single_client_config(manifest, client)?;
    }

    Ok(())
}

fn sync_single_client_config(manifest: &Manifest, client: Client) -> BackendResult<()> {
    let path = output_path_for_client(client).ok_or_else(|| missing_config_error(client))?;
    let rendered_servers = rendered_servers_for_client(manifest, client)?;

    match client {
        Client::ClaudeDesktop | Client::Cursor => {
            let mut servers = Map::new();
            for server in &rendered_servers {
                let raw_server = build_json_server_config(server).map_err(|error| {
                    error
                        .with_client(client.as_code().to_string())
                        .with_server_name(server.name.clone())
                })?;
                servers.insert(server.name.clone(), raw_server);
            }

            write_json_client_config(&path, servers)
        }
        Client::Codex => {
            let mut servers = TomlMap::new();
            for server in &rendered_servers {
                let raw_server = build_codex_server_config(server);
                servers.insert(server.name.clone(), raw_server);
            }

            write_codex_client_config(&path, servers)
        }
    }
}

fn rendered_servers_for_client(
    manifest: &Manifest,
    client: Client,
) -> BackendResult<Vec<RenderedServerConfig>> {
    let mut rendered = Vec::new();

    for server in &manifest.servers {
        if server.status != ManifestServerStatus::Enabled {
            continue;
        }

        if !manifest_store::server_targets_client(server, client) {
            continue;
        }

        let mut command = server.command.clone();
        let mut args = server.args.clone();
        if server.managed && server.sandbox.enabled {
            let shim_path = sandbox_shim::shim_path(&server.id)?;
            if !shim_path.exists() {
                warn!(
                    "Skipping sync for sandboxed server '{}' on {} because shim is missing: {}",
                    server.name,
                    client.as_label(),
                    shim_path.display()
                );
                continue;
            }
            command = shim_path.to_string_lossy().to_string();
            args = Vec::new();
        }

        rendered.push(RenderedServerConfig {
            name: server.name.clone(),
            command,
            args,
            env: server.env.clone(),
            cwd: server.cwd.clone(),
        });
    }

    Ok(rendered)
}

fn build_json_server_config(server: &RenderedServerConfig) -> BackendResult<Value> {
    let mut raw_server = Map::new();
    raw_server.insert("command".to_string(), Value::String(server.command.clone()));
    raw_server.insert(
        "args".to_string(),
        Value::Array(
            server
                .args
                .iter()
                .map(|value| Value::String(value.clone()))
                .collect(),
        ),
    );

    if !server.env.is_empty() {
        let env_value = serde_json::to_value(&server.env).map_err(|error| {
            BackendError::new(
                ErrorCode::State,
                format!(
                    "Failed to serialize env map for '{}': {}",
                    server.name, error
                ),
            )
        })?;
        raw_server.insert("env".to_string(), env_value);
    }

    if let Some(cwd) = &server.cwd {
        raw_server.insert("cwd".to_string(), Value::String(cwd.clone()));
    }

    Ok(Value::Object(raw_server))
}

fn build_codex_server_config(server: &RenderedServerConfig) -> TomlValue {
    let mut raw_server = TomlMap::new();
    raw_server.insert(
        "command".to_string(),
        TomlValue::String(server.command.clone()),
    );

    if !server.args.is_empty() {
        raw_server.insert(
            "args".to_string(),
            TomlValue::Array(
                server
                    .args
                    .iter()
                    .map(|value| TomlValue::String(value.clone()))
                    .collect(),
            ),
        );
    }

    if !server.env.is_empty() {
        let env_table = server
            .env
            .iter()
            .map(|(key, value)| (key.clone(), TomlValue::String(value.clone())))
            .collect::<TomlMap<_, _>>();
        raw_server.insert("env".to_string(), TomlValue::Table(env_table));
    }

    if let Some(cwd) = &server.cwd {
        raw_server.insert("cwd".to_string(), TomlValue::String(cwd.clone()));
    }

    TomlValue::Table(raw_server)
}

fn write_json_client_config(path: &Path, servers: Map<String, Value>) -> BackendResult<()> {
    let mut root = read_existing_json_root(path)?;
    root.insert("mcpServers".to_string(), Value::Object(servers));
    write_config_json(path, &Value::Object(root))
}

fn read_existing_json_root(path: &Path) -> BackendResult<Map<String, Value>> {
    if !path.exists() {
        return Ok(Map::new());
    }

    let content = fs::read_to_string(path)
        .map_err(|error| BackendError::io_error("read config", path, &error))?;
    if content.trim().is_empty() {
        return Ok(Map::new());
    }

    let parsed: Value = serde_json::from_str(&content).map_err(|error| {
        BackendError::new(
            ErrorCode::MalformedJson,
            format!("Failed to parse JSON config {}: {}", path.display(), error),
        )
        .with_path(path.to_string_lossy().to_string())
    })?;

    parsed.as_object().cloned().ok_or_else(|| {
        BackendError::new(
            ErrorCode::Validation,
            format!("JSON config {} must contain an object root", path.display()),
        )
        .with_path(path.to_string_lossy().to_string())
    })
}

fn write_codex_client_config(
    path: &Path,
    servers: TomlMap<String, TomlValue>,
) -> BackendResult<()> {
    let mut root = read_existing_toml_root(path)?;
    root.insert("mcp_servers".to_string(), TomlValue::Table(servers));
    write_config_toml(path, &TomlValue::Table(root))
}

fn read_existing_toml_root(path: &Path) -> BackendResult<TomlMap<String, TomlValue>> {
    if !path.exists() {
        return Ok(TomlMap::new());
    }

    let content = fs::read_to_string(path)
        .map_err(|error| BackendError::io_error("read config", path, &error))?;
    if content.trim().is_empty() {
        return Ok(TomlMap::new());
    }

    let parsed: TomlValue = toml::from_str(&content).map_err(|error| {
        BackendError::new(
            ErrorCode::MalformedJson,
            format!("Failed to parse TOML config {}: {}", path.display(), error),
        )
        .with_path(path.to_string_lossy().to_string())
    })?;

    parsed.as_table().cloned().ok_or_else(|| {
        BackendError::new(
            ErrorCode::Validation,
            format!("TOML config {} must contain a table root", path.display()),
        )
        .with_path(path.to_string_lossy().to_string())
    })
}

fn write_config_toml(path: &Path, value: &TomlValue) -> BackendResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| BackendError::io_error("create config directory", parent, &error))?;
    }

    let serialized = toml::to_string_pretty(value).map_err(|error| {
        BackendError::new(
            ErrorCode::State,
            format!("Failed to serialize config TOML: {}", error),
        )
        .with_path(path.to_string_lossy().to_string())
    })?;

    fs::write(path, format!("{serialized}\n"))
        .map_err(|error| BackendError::io_error("write config", path, &error))
}

fn output_path_for_client(client: Client) -> Option<PathBuf> {
    mcp_config_reader::find_existing_config_path(client)
        .or_else(|| mcp_config_reader::default_config_path(client))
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

fn missing_config_error(client: Client) -> BackendError {
    let mut error = BackendError::new(
        ErrorCode::MissingConfigFile,
        format!("No config file path is available for {}", client.as_label()),
    )
    .with_client(client.as_code().to_string());

    if let Some(default_path) = mcp_config_reader::default_config_path(client) {
        error = error.with_path(default_path.to_string_lossy().to_string());
    }

    error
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
        std::env::temp_dir().join(format!("mcp-server-manager-output-engine-{nonce}.{suffix}"))
    }

    #[test]
    fn json_sync_preserves_unrelated_root_fields() {
        let path = unique_temp_path("json");
        fs::write(
            &path,
            r#"{
  "theme": "dark",
  "mcpServers": {
    "old": {
      "command": "node",
      "args": ["old.js"]
    }
  }
}"#,
        )
        .expect("failed to write fixture JSON");

        let mut servers = Map::new();
        let mut server = Map::new();
        server.insert("command".to_string(), Value::String("node".to_string()));
        server.insert(
            "args".to_string(),
            Value::Array(vec![Value::String("new.js".to_string())]),
        );
        servers.insert("new".to_string(), Value::Object(server));

        write_json_client_config(&path, servers).expect("json sync should succeed");

        let content = fs::read_to_string(&path).expect("failed to read synced JSON");
        let value: Value = serde_json::from_str(&content).expect("failed to parse synced JSON");
        let root = value.as_object().expect("root must be an object");
        assert_eq!(
            root.get("theme").and_then(Value::as_str),
            Some("dark"),
            "unrelated root key should be preserved"
        );

        let synced_servers = root
            .get("mcpServers")
            .and_then(Value::as_object)
            .expect("mcpServers must be present");
        assert!(
            synced_servers.get("new").is_some(),
            "new server should be present after sync"
        );
        assert!(
            synced_servers.get("old").is_none(),
            "old server should be replaced by synced server set"
        );

        let _ = fs::remove_file(path);
    }

    #[test]
    fn codex_sync_preserves_unrelated_root_fields() {
        let path = unique_temp_path("toml");
        fs::write(
            &path,
            r#"[profile]
name = "default"

[mcp_servers.old]
command = "node"
args = ["old.js"]
"#,
        )
        .expect("failed to write fixture TOML");

        let mut servers = TomlMap::new();
        let mut server = TomlMap::new();
        server.insert("command".to_string(), TomlValue::String("node".to_string()));
        server.insert(
            "args".to_string(),
            TomlValue::Array(vec![TomlValue::String("new.js".to_string())]),
        );
        servers.insert("new".to_string(), TomlValue::Table(server));

        write_codex_client_config(&path, servers).expect("codex sync should succeed");

        let content = fs::read_to_string(&path).expect("failed to read synced TOML");
        let value: TomlValue = toml::from_str(&content).expect("failed to parse synced TOML");
        let root = value.as_table().expect("root must be a table");

        assert!(
            root.get("profile").is_some(),
            "unrelated root table should be preserved"
        );
        let synced_servers = root
            .get("mcp_servers")
            .and_then(TomlValue::as_table)
            .expect("mcp_servers must be present");
        assert!(
            synced_servers.get("new").is_some(),
            "new server should be present after sync"
        );
        assert!(
            synced_servers.get("old").is_none(),
            "old server should be replaced by synced server set"
        );

        let _ = fs::remove_file(path);
    }
}
