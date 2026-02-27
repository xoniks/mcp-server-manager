use crate::{
    backend_error::{BackendError, BackendResult, ErrorCode},
    manifest_store::ManifestServer,
};
use serde::Serialize;
use std::{
    env, fs,
    path::{Path, PathBuf},
};

const PORT_BIND_FLAGS: [&str; 7] = [
    "--port",
    "-p",
    "--host",
    "--listen",
    "--bind",
    "--address",
    "--socket",
];

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SandboxCoverageLevel {
    Full,
    Partial,
    NotAvailable,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxCoverage {
    pub level: SandboxCoverageLevel,
    pub explanation: String,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ShimDiagnosticStatus {
    Ready,
    Missing,
    Corrupt,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShimDiagnostic {
    pub status: ShimDiagnosticStatus,
    pub summary: String,
}

pub fn classify_coverage(server: &ManifestServer) -> SandboxCoverage {
    if is_binary_runtime(server) {
        return SandboxCoverage {
            level: SandboxCoverageLevel::NotAvailable,
            explanation: "Sandbox shim is unavailable for binary/direct-executable runtimes."
                .to_string(),
        };
    }

    let port_binding = has_port_binding_hints(&server.command, &server.args, &server.env);
    let exec_capable = server.capabilities.process_exec;

    if port_binding && exec_capable {
        return SandboxCoverage {
            level: SandboxCoverageLevel::Partial,
            explanation: "Partial coverage: server appears to bind ports and execute subprocesses. The shim can only enforce env filtering, working-directory restriction, and proxy-based network controls.".to_string(),
        };
    }

    if port_binding {
        return SandboxCoverage {
            level: SandboxCoverageLevel::Partial,
            explanation: "Partial coverage: server appears to bind a port. The shim enforces env/working-directory/proxy controls, but cannot fully contain port-bound behavior.".to_string(),
        };
    }

    if exec_capable {
        return SandboxCoverage {
            level: SandboxCoverageLevel::Partial,
            explanation: "Partial coverage: server may execute subprocesses. The shim enforces env/working-directory/proxy controls only at process startup.".to_string(),
        };
    }

    SandboxCoverage {
        level: SandboxCoverageLevel::Full,
        explanation: "Full Phase 2 shim coverage: stdio server without port-binding or subprocess-execution signals.".to_string(),
    }
}

pub fn install_shim(server: &ManifestServer) -> BackendResult<PathBuf> {
    if !server.managed {
        return Err(BackendError::new(
            ErrorCode::Validation,
            format!(
                "Cannot install sandbox shim for unmanaged server '{}'",
                server.name
            ),
        ));
    }

    let path = shim_path(&server.id)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| BackendError::io_error("create shim directory", parent, &error))?;
    }

    let script = {
        #[cfg(target_os = "windows")]
        {
            render_shim_windows(server)
        }
        #[cfg(not(target_os = "windows"))]
        {
            render_shim(server)
        }
    };
    fs::write(&path, script)
        .map_err(|error| BackendError::io_error("write shim", &path, &error))?;

    #[cfg(unix)]
    set_unix_executable(&path)?;
    Ok(path)
}

pub fn remove_shim(server_id: &str) -> BackendResult<()> {
    let path = shim_path(server_id)?;
    if !path.exists() {
        return Ok(());
    }

    fs::remove_file(&path).map_err(|error| BackendError::io_error("remove shim", &path, &error))
}

pub fn installed_shim_path(server_id: &str) -> BackendResult<Option<PathBuf>> {
    let path = shim_path(server_id)?;
    if path.exists() {
        Ok(Some(path))
    } else {
        Ok(None)
    }
}

pub fn diagnose_shim(server_id: &str) -> BackendResult<ShimDiagnostic> {
    let path = shim_path(server_id)?;
    if !path.exists() {
        return Ok(ShimDiagnostic {
            status: ShimDiagnosticStatus::Missing,
            summary: format!("Sandbox shim file is missing at {}", path.display()),
        });
    }

    let metadata = fs::metadata(&path)
        .map_err(|error| BackendError::io_error("read shim metadata", &path, &error))?;
    if !metadata.is_file() {
        return Ok(ShimDiagnostic {
            status: ShimDiagnosticStatus::Corrupt,
            summary: format!(
                "Sandbox shim path is not a regular file: {}",
                path.display()
            ),
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = metadata.permissions().mode();
        if mode & 0o111 == 0 {
            return Ok(ShimDiagnostic {
                status: ShimDiagnosticStatus::Corrupt,
                summary: format!(
                    "Sandbox shim is not executable (mode {:o}): {}",
                    mode & 0o7777,
                    path.display()
                ),
            });
        }
    }

    let content =
        fs::read(&path).map_err(|error| BackendError::io_error("read shim", &path, &error))?;
    if content.is_empty() {
        return Ok(ShimDiagnostic {
            status: ShimDiagnosticStatus::Corrupt,
            summary: format!("Sandbox shim is empty: {}", path.display()),
        });
    }

    let text = String::from_utf8_lossy(&content);
    if !shim_content_has_expected_markers(&text) {
        return Ok(ShimDiagnostic {
            status: ShimDiagnosticStatus::Corrupt,
            summary: format!(
                "Sandbox shim appears corrupted or was not generated by MCP Server Manager: {}",
                path.display()
            ),
        });
    }

    Ok(ShimDiagnostic {
        status: ShimDiagnosticStatus::Ready,
        summary: format!("Sandbox shim is ready: {}", path.display()),
    })
}

pub fn shim_path(server_id: &str) -> BackendResult<PathBuf> {
    let filename = {
        #[cfg(target_os = "windows")]
        {
            format!("{server_id}.cmd")
        }
        #[cfg(not(target_os = "windows"))]
        {
            format!("{server_id}.sh")
        }
    };

    home_dir()
        .map(|home| {
            home.join(".mcp-manager")
                .join("shims")
                .join(filename)
        })
        .ok_or_else(|| {
            BackendError::new(
                ErrorCode::State,
                "Unable to determine home directory for sandbox shim path",
            )
        })
}

fn render_shim_windows(server: &ManifestServer) -> String {
    let configured_env_keys = sorted_unique_strings(server.env.keys().cloned());
    let allowed_env_keys = sorted_unique_strings(server.sandbox.allowed_env_keys.clone());

    let blocked_env_keys = configured_env_keys
        .into_iter()
        .filter(|key| !allowed_env_keys.contains(key))
        .collect::<Vec<_>>();

    let mut script = String::new();
    script.push_str("@ECHO OFF\r\n");
    script.push_str("REM Generated by MCP Server Manager. Do not edit manually.\r\n");

    for key in &blocked_env_keys {
        script.push_str("SET ");
        script.push_str(key);
        script.push_str("=\r\n");
    }

    if server.sandbox.block_network {
        script.push_str("SET HTTP_PROXY=http://127.0.0.1:9\r\n");
        script.push_str("SET HTTPS_PROXY=http://127.0.0.1:9\r\n");
        script.push_str("SET ALL_PROXY=socks5://127.0.0.1:9\r\n");
        script.push_str("SET NO_PROXY=localhost,127.0.0.1,::1\r\n");
        script.push_str("SET http_proxy=http://127.0.0.1:9\r\n");
        script.push_str("SET https_proxy=http://127.0.0.1:9\r\n");
        script.push_str("SET all_proxy=socks5://127.0.0.1:9\r\n");
        script.push_str("SET no_proxy=localhost,127.0.0.1,::1\r\n");
    }

    if let Some(restrict_dir) = server
        .sandbox
        .restrict_working_dir
        .as_ref()
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
    {
        script.push_str("CD /D ");
        script.push_str(&cmd_quote(restrict_dir));
        script.push_str("\r\n");
        script.push_str("IF ERRORLEVEL 1 EXIT /B %ERRORLEVEL%\r\n");
    }

    script.push_str(&cmd_quote(&server.command));
    for arg in &server.args {
        script.push(' ');
        script.push_str(&cmd_quote(arg));
    }
    script.push_str("\r\n");
    script.push_str("EXIT /B %ERRORLEVEL%\r\n");
    script
}

fn render_shim(server: &ManifestServer) -> String {
    let configured_env_keys = sorted_unique_strings(server.env.keys().cloned());
    let allowed_env_keys = sorted_unique_strings(server.sandbox.allowed_env_keys.clone());

    let mut script = String::new();
    script.push_str("#!/usr/bin/env bash\n");
    script.push_str("set -euo pipefail\n\n");
    script.push_str("# Generated by MCP Server Manager. Do not edit manually.\n");
    script.push_str("ORIGINAL_COMMAND=");
    script.push_str(&shell_quote(&server.command));
    script.push('\n');
    script.push_str("ORIGINAL_ARGS=(\n");
    for arg in &server.args {
        script.push_str("  ");
        script.push_str(&shell_quote(arg));
        script.push('\n');
    }
    script.push_str(")\n\n");

    script.push_str("CONFIGURED_ENV_KEYS=(\n");
    for key in &configured_env_keys {
        script.push_str("  ");
        script.push_str(&shell_quote(key));
        script.push('\n');
    }
    script.push_str(")\n\n");

    script.push_str("ALLOWED_ENV_KEYS=(\n");
    for key in &allowed_env_keys {
        script.push_str("  ");
        script.push_str(&shell_quote(key));
        script.push('\n');
    }
    script.push_str(")\n\n");

    script.push_str("# Drop configured env keys that are not explicitly approved.\n");
    script.push_str("for key in \"${CONFIGURED_ENV_KEYS[@]}\"; do\n");
    script.push_str("  allowed=0\n");
    script.push_str("  for allowed_key in \"${ALLOWED_ENV_KEYS[@]}\"; do\n");
    script.push_str("    if [[ \"$key\" == \"$allowed_key\" ]]; then\n");
    script.push_str("      allowed=1\n");
    script.push_str("      break\n");
    script.push_str("    fi\n");
    script.push_str("  done\n");
    script.push_str("  if [[ \"$allowed\" -eq 0 ]]; then\n");
    script.push_str("    unset \"$key\"\n");
    script.push_str("  fi\n");
    script.push_str("done\n\n");

    if server.sandbox.block_network {
        script.push_str("# Soft network blocking via invalid proxy routing.\n");
        script.push_str("export HTTP_PROXY='http://127.0.0.1:9'\n");
        script.push_str("export HTTPS_PROXY='http://127.0.0.1:9'\n");
        script.push_str("export ALL_PROXY='socks5://127.0.0.1:9'\n");
        script.push_str("export NO_PROXY='localhost,127.0.0.1,::1'\n");
        script.push_str("export http_proxy=\"$HTTP_PROXY\"\n");
        script.push_str("export https_proxy=\"$HTTPS_PROXY\"\n");
        script.push_str("export all_proxy=\"$ALL_PROXY\"\n");
        script.push_str("export no_proxy=\"$NO_PROXY\"\n\n");
    }

    if let Some(restrict_dir) = server
        .sandbox
        .restrict_working_dir
        .as_ref()
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
    {
        script.push_str("# Enforce sandbox working directory.\n");
        script.push_str("if [[ ! -d ");
        script.push_str(&shell_quote(restrict_dir));
        script.push_str(" ]]; then\n");
        script.push_str("  echo \"Sandbox working directory missing: ");
        script.push_str(&escape_for_double_quotes(restrict_dir));
        script.push_str("\" >&2\n");
        script.push_str("  exit 1\n");
        script.push_str("fi\n");
        script.push_str("cd ");
        script.push_str(&shell_quote(restrict_dir));
        script.push_str("\n\n");
    }

    script.push_str("exec \"$ORIGINAL_COMMAND\" \"${ORIGINAL_ARGS[@]}\"\n");
    script
}

fn is_binary_runtime(server: &ManifestServer) -> bool {
    server.runtime == "unknown"
}

fn has_port_binding_hints(
    command: &str,
    args: &[String],
    env: &std::collections::HashMap<String, String>,
) -> bool {
    if token_has_port_binding_hint(command) {
        return true;
    }

    for arg in args {
        let token = arg.trim();
        if token.is_empty() {
            continue;
        }

        if PORT_BIND_FLAGS.iter().any(|flag| *flag == token) {
            return true;
        }

        if let Some((flag, _value)) = token.split_once('=') {
            if PORT_BIND_FLAGS.iter().any(|candidate| *candidate == flag) {
                return true;
            }
        }

        if token_has_port_binding_hint(token) {
            return true;
        }
    }

    for (key, value) in env {
        let upper = key.to_ascii_uppercase();
        if (upper == "PORT"
            || upper.ends_with("_PORT")
            || upper.contains("LISTEN")
            || upper.contains("BIND")
            || upper.contains("HOST"))
            && !value.trim().is_empty()
        {
            return true;
        }
    }

    false
}

fn token_has_port_binding_hint(value: &str) -> bool {
    let normalized = value
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }

    if normalized.contains("0.0.0.0:") || normalized.contains("[::]:") {
        return true;
    }

    if let Some((_, suffix)) = normalized.rsplit_once(':') {
        return suffix.chars().all(|character| character.is_ascii_digit())
            && (1..=5).contains(&suffix.len());
    }

    false
}

fn shim_content_has_expected_markers(text: &str) -> bool {
    if !text.contains("Generated by MCP Server Manager") {
        return false;
    }

    #[cfg(target_os = "windows")]
    {
        text.contains("@ECHO OFF") && text.contains("EXIT /B %ERRORLEVEL%")
    }

    #[cfg(not(target_os = "windows"))]
    {
        text.contains("ORIGINAL_COMMAND=") && text.contains("exec \"$ORIGINAL_COMMAND\"")
    }
}

fn sorted_unique_strings(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut entries = values
        .into_iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    entries.sort();
    entries.dedup();
    entries
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn escape_for_double_quotes(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn cmd_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("USERPROFILE").map(PathBuf::from))
}

#[cfg(unix)]
fn set_unix_executable(path: &Path) -> BackendResult<()> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = fs::metadata(path)
        .map_err(|error| BackendError::io_error("read shim metadata", path, &error))?;
    let mut permissions = metadata.permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(path, permissions)
        .map_err(|error| BackendError::io_error("set shim permissions", path, &error))
}

#[cfg(not(unix))]
fn set_unix_executable(_path: &Path) -> BackendResult<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::shim_content_has_expected_markers;

    #[test]
    fn shim_marker_validation_rejects_unrelated_text() {
        assert!(!shim_content_has_expected_markers("not a shim"));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn shim_marker_validation_accepts_windows_markers() {
        let content = "@ECHO OFF\r\nREM Generated by MCP Server Manager. Do not edit manually.\r\nEXIT /B %ERRORLEVEL%\r\n";
        assert!(shim_content_has_expected_markers(content));
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn shim_marker_validation_accepts_unix_markers() {
        let content = "#!/usr/bin/env bash\n# Generated by MCP Server Manager. Do not edit manually.\nORIGINAL_COMMAND='node'\nexec \"$ORIGINAL_COMMAND\" \"${ORIGINAL_ARGS[@]}\"\n";
        assert!(shim_content_has_expected_markers(content));
    }
}
