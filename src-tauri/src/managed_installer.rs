use crate::{
    backend_error::{BackendError, BackendResult, ErrorCode},
    manifest_store::ManifestServer,
};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Debug, Clone)]
pub struct ManagedInstallResult {
    pub install_path: String,
    pub command: String,
    pub args: Vec<String>,
    pub package: Option<String>,
    pub version: Option<String>,
    pub runtime: String,
}

#[derive(Debug, Clone)]
struct NodePackageSpec {
    package: String,
    version: Option<String>,
    raw_spec: String,
}

pub fn reinstall_external_server(
    server: &ManifestServer,
    install_path: &Path,
) -> BackendResult<ManagedInstallResult> {
    let spec = detect_node_package_spec(server).ok_or_else(|| {
        BackendError::new(
            ErrorCode::Validation,
            format!(
                "Automatic managed conversion currently supports Node package-based MCP servers only. '{}' could not be mapped to a managed package install.",
                server.name
            ),
        )
        .with_server_name(server.name.clone())
    })?;

    reset_install_directory(install_path, server)?;
    write_managed_package_manifest(install_path, server)?;
    install_node_package(install_path, server, &spec)?;

    let entrypoint = resolve_node_entrypoint(install_path, server, &spec)?;
    let mut managed_args = vec![entrypoint.to_string_lossy().to_string()];
    managed_args.extend(derive_server_args_after_package(server, &spec));

    Ok(ManagedInstallResult {
        install_path: install_path.to_string_lossy().to_string(),
        command: "node".to_string(),
        args: managed_args,
        package: Some(spec.package.clone()),
        version: spec.version.clone(),
        runtime: "node".to_string(),
    })
}

fn detect_node_package_spec(server: &ManifestServer) -> Option<NodePackageSpec> {
    if let Some(spec) = parse_node_package_spec_token(&server.command) {
        return Some(spec);
    }

    for arg in &server.args {
        if let Some(spec) = parse_node_package_spec_token(arg) {
            return Some(spec);
        }
    }

    server.package.as_ref().and_then(|package| {
        if !package.starts_with("@modelcontextprotocol/server-") {
            return None;
        }

        let version = server
            .version
            .clone()
            .filter(|value| !value.trim().is_empty());
        let raw_spec = if let Some(version) = &version {
            format!("{package}@{version}")
        } else {
            package.clone()
        };

        Some(NodePackageSpec {
            package: package.clone(),
            version,
            raw_spec,
        })
    })
}

fn parse_node_package_spec_token(token: &str) -> Option<NodePackageSpec> {
    let mut trimmed = token.trim();
    loop {
        let normalized = trimmed
            .trim_start_matches(|character| matches!(character, '"' | '\'' | '(' | '[' | '{'))
            .trim_end_matches(|character| {
                matches!(character, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
            });
        if normalized == trimmed {
            break;
        }
        trimmed = normalized;
    }

    if trimmed.is_empty() {
        return None;
    }

    if !trimmed.starts_with("@modelcontextprotocol/server-") {
        return None;
    }

    let mut package = trimmed.to_string();
    let mut version = None;

    if let Some(at_index) = trimmed.rfind('@') {
        if at_index > 0 && trimmed[..at_index].starts_with("@modelcontextprotocol/server-") {
            package = trimmed[..at_index].to_string();
            let parsed_version = trimmed[at_index + 1..].trim().to_string();
            if !parsed_version.is_empty() {
                version = Some(parsed_version);
            }
        }
    }

    let raw_spec = if let Some(version) = &version {
        format!("{package}@{version}")
    } else {
        package.clone()
    };

    Some(NodePackageSpec {
        package,
        version,
        raw_spec,
    })
}

fn reset_install_directory(path: &Path, server: &ManifestServer) -> BackendResult<()> {
    if path.exists() {
        fs::remove_dir_all(path).map_err(|error| {
            BackendError::io_error("reset managed install directory", path, &error)
                .with_server_name(server.name.clone())
        })?;
    }

    fs::create_dir_all(path).map_err(|error| {
        BackendError::io_error("create managed install directory", path, &error)
            .with_server_name(server.name.clone())
    })
}

fn write_managed_package_manifest(path: &Path, server: &ManifestServer) -> BackendResult<()> {
    let package_json_path = path.join("package.json");
    let package_name = format!(
        "mcp-manager-{}",
        server
            .id
            .chars()
            .map(|character| {
                if character.is_ascii_alphanumeric() {
                    character.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .trim_matches('-')
    );

    let manifest_json = serde_json::json!({
        "name": package_name,
        "private": true,
        "description": format!("Managed install for MCP server '{}'", server.name),
        "version": "0.0.0"
    });

    let serialized = serde_json::to_string_pretty(&manifest_json).map_err(|error| {
        BackendError::new(
            ErrorCode::State,
            format!(
                "Failed to serialize managed install package.json for '{}': {}",
                server.name, error
            ),
        )
        .with_server_name(server.name.clone())
        .with_path(package_json_path.to_string_lossy().to_string())
    })?;

    fs::write(&package_json_path, format!("{serialized}\n")).map_err(|error| {
        BackendError::io_error(
            "write managed install package.json",
            &package_json_path,
            &error,
        )
        .with_server_name(server.name.clone())
    })
}

fn install_node_package(
    install_path: &Path,
    server: &ManifestServer,
    spec: &NodePackageSpec,
) -> BackendResult<()> {
    let output = Command::new("npm")
        .arg("install")
        .arg("--no-save")
        .arg("--no-audit")
        .arg("--no-fund")
        .arg(&spec.raw_spec)
        .current_dir(install_path)
        .output()
        .map_err(|error| {
            let code = if error.kind() == std::io::ErrorKind::NotFound {
                ErrorCode::Validation
            } else if error.kind() == std::io::ErrorKind::PermissionDenied {
                ErrorCode::PermissionDenied
            } else {
                ErrorCode::Io
            };

            BackendError::new(
                code,
                format!(
                    "Failed to run npm install for '{}' (package '{}'): {}",
                    server.name, spec.raw_spec, error
                ),
            )
            .with_server_name(server.name.clone())
            .with_path(install_path.to_string_lossy().to_string())
        })?;

    if output.status.success() {
        return Ok(());
    }

    let stdout = shorten_output(String::from_utf8_lossy(&output.stdout).to_string());
    let stderr = shorten_output(String::from_utf8_lossy(&output.stderr).to_string());
    Err(BackendError::new(
        ErrorCode::State,
        format!(
            "Managed reinstall failed for '{}' while installing '{}'. Exit: {:?}. stderr: {}{}",
            server.name,
            spec.raw_spec,
            output.status.code(),
            if stderr.is_empty() {
                "none"
            } else {
                stderr.as_str()
            },
            if stdout.is_empty() {
                String::new()
            } else {
                format!("; stdout: {stdout}")
            }
        ),
    )
    .with_server_name(server.name.clone())
    .with_path(install_path.to_string_lossy().to_string()))
}

fn resolve_node_entrypoint(
    install_path: &Path,
    server: &ManifestServer,
    spec: &NodePackageSpec,
) -> BackendResult<PathBuf> {
    let installed_package_json = install_path
        .join("node_modules")
        .join(&spec.package)
        .join("package.json");
    let package_root = installed_package_json.parent().ok_or_else(|| {
        BackendError::new(
            ErrorCode::State,
            format!(
                "Failed to resolve package root for managed install of '{}'",
                server.name
            ),
        )
        .with_server_name(server.name.clone())
        .with_path(installed_package_json.to_string_lossy().to_string())
    })?;

    let package_json_content = fs::read_to_string(&installed_package_json).map_err(|error| {
        BackendError::io_error(
            "read installed package.json",
            &installed_package_json,
            &error,
        )
        .with_server_name(server.name.clone())
    })?;

    let package_json: Value = serde_json::from_str(&package_json_content).map_err(|error| {
        BackendError::new(
            ErrorCode::MalformedJson,
            format!(
                "Failed to parse installed package.json for '{}' at {}: {}",
                server.name,
                installed_package_json.display(),
                error
            ),
        )
        .with_server_name(server.name.clone())
        .with_path(installed_package_json.to_string_lossy().to_string())
    })?;

    let relative_bin = match package_json.get("bin") {
        Some(Value::String(path)) => path.to_string(),
        Some(Value::Object(entries)) => {
            select_bin_path(entries, &spec.package).ok_or_else(|| {
                BackendError::new(
                    ErrorCode::Validation,
                    format!(
                        "Installed package '{}' for '{}' does not expose a usable bin entry",
                        spec.package, server.name
                    ),
                )
                .with_server_name(server.name.clone())
                .with_path(installed_package_json.to_string_lossy().to_string())
            })?
        }
        _ => {
            return Err(BackendError::new(
                ErrorCode::Validation,
                format!(
                    "Installed package '{}' for '{}' does not define a bin entry",
                    spec.package, server.name
                ),
            )
            .with_server_name(server.name.clone())
            .with_path(installed_package_json.to_string_lossy().to_string()))
        }
    };

    let entrypoint = package_root.join(relative_bin);
    if !entrypoint.exists() {
        return Err(BackendError::new(
            ErrorCode::NotFound,
            format!(
                "Managed entrypoint {} is missing after reinstall for '{}'",
                entrypoint.display(),
                server.name
            ),
        )
        .with_server_name(server.name.clone())
        .with_path(entrypoint.to_string_lossy().to_string()));
    }

    Ok(entrypoint)
}

fn select_bin_path(entries: &serde_json::Map<String, Value>, package_name: &str) -> Option<String> {
    let package_basename = package_name.split('/').next_back().unwrap_or(package_name);

    entries
        .get(package_basename)
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            entries
                .get(package_name)
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .or_else(|| {
            entries
                .iter()
                .find_map(|(_name, value)| value.as_str().map(str::to_string))
        })
}

fn derive_server_args_after_package(
    server: &ManifestServer,
    spec: &NodePackageSpec,
) -> Vec<String> {
    let mut package_index = None;
    for (index, arg) in server.args.iter().enumerate() {
        if token_matches_spec(arg, spec) {
            package_index = Some(index);
            break;
        }
    }

    let mut args = if let Some(index) = package_index {
        server
            .args
            .iter()
            .skip(index + 1)
            .cloned()
            .collect::<Vec<_>>()
    } else {
        server.args.clone()
    };

    while args.first().is_some_and(|token| token.trim() == "--") {
        args.remove(0);
    }

    args
}

fn token_matches_spec(token: &str, spec: &NodePackageSpec) -> bool {
    let Some(parsed) = parse_node_package_spec_token(token) else {
        return false;
    };

    if parsed.package != spec.package {
        return false;
    }

    if parsed.version.is_none() || spec.version.is_none() {
        return true;
    }

    parsed.version == spec.version
}

fn shorten_output(text: String) -> String {
    const LIMIT: usize = 500;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    if trimmed.chars().count() <= LIMIT {
        return trimmed.to_string();
    }

    let shortened: String = trimmed.chars().take(LIMIT).collect();
    format!("{shortened}...")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest_store::{self, ManifestServer};

    fn test_server(command: &str, args: Vec<&str>) -> ManifestServer {
        let mut server = manifest_store::new_managed_server(
            crate::mcp_config_reader::Client::ClaudeDesktop,
            "test".to_string(),
            command.to_string(),
            args.into_iter().map(str::to_string).collect(),
        );
        server.managed = false;
        server
    }

    #[test]
    fn package_spec_detects_versioned_token() {
        let parsed = parse_node_package_spec_token("@modelcontextprotocol/server-filesystem@1.2.3")
            .expect("package should parse");
        assert_eq!(parsed.package, "@modelcontextprotocol/server-filesystem");
        assert_eq!(parsed.version.as_deref(), Some("1.2.3"));
        assert_eq!(
            parsed.raw_spec,
            "@modelcontextprotocol/server-filesystem@1.2.3"
        );
    }

    #[test]
    fn package_spec_parses_wrapped_token_with_punctuation() {
        let parsed = parse_node_package_spec_token("'@modelcontextprotocol/server-fetch@latest',")
            .expect("package should parse");
        assert_eq!(parsed.package, "@modelcontextprotocol/server-fetch");
        assert_eq!(parsed.version.as_deref(), Some("latest"));
        assert_eq!(parsed.raw_spec, "@modelcontextprotocol/server-fetch@latest");
    }

    #[test]
    fn package_spec_parses_nested_wrappers() {
        let parsed = parse_node_package_spec_token("(\"@modelcontextprotocol/server-memory@0.6.1\");")
            .expect("package should parse");
        assert_eq!(parsed.package, "@modelcontextprotocol/server-memory");
        assert_eq!(parsed.version.as_deref(), Some("0.6.1"));
        assert_eq!(parsed.raw_spec, "@modelcontextprotocol/server-memory@0.6.1");
    }

    #[test]
    fn detect_spec_falls_back_to_manifest_package_and_version() {
        let mut server = test_server("node", vec!["dist/index.js"]);
        server.package = Some("@modelcontextprotocol/server-memory".to_string());
        server.version = Some("0.6.1".to_string());

        let spec = detect_node_package_spec(&server).expect("package spec should be detected");
        assert_eq!(spec.package, "@modelcontextprotocol/server-memory");
        assert_eq!(spec.version.as_deref(), Some("0.6.1"));
        assert_eq!(spec.raw_spec, "@modelcontextprotocol/server-memory@0.6.1");
    }

    #[test]
    fn derive_args_skips_package_manager_prefix_tokens() {
        let server = test_server(
            "npx",
            vec![
                "-y",
                "@modelcontextprotocol/server-filesystem",
                "--",
                "/tmp/project",
            ],
        );
        let spec =
            detect_node_package_spec(&server).expect("package spec should be detected from args");
        let args = derive_server_args_after_package(&server, &spec);
        assert_eq!(args, vec!["/tmp/project".to_string()]);
    }

    #[test]
    fn derive_args_keeps_original_args_when_command_is_package() {
        let server = test_server(
            "@modelcontextprotocol/server-filesystem",
            vec!["/tmp/project", "--readonly"],
        );
        let spec = detect_node_package_spec(&server)
            .expect("package spec should be detected from command");
        let args = derive_server_args_after_package(&server, &spec);
        assert_eq!(args, vec!["/tmp/project", "--readonly"]);
    }

    #[test]
    fn select_bin_prefers_package_basename_key() {
        let entries = serde_json::json!({
            "server-filesystem": "dist/primary.js",
            "fallback": "dist/fallback.js"
        })
        .as_object()
        .expect("bin map")
        .clone();
        let selected = select_bin_path(&entries, "@modelcontextprotocol/server-filesystem");
        assert_eq!(selected.as_deref(), Some("dist/primary.js"));
    }
}
