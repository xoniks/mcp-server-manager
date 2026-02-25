use crate::manifest_store::{
    AnalysisConfidence, CapabilityProfile, FilesystemCapability, FilesystemScope, NetworkCapability,
};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::OnceLock,
};

const KNOWN_PACKAGE_MAP_JSON: &str = include_str!("../assets/capability_package_map.json");
const PATH_FLAGS: [&str; 11] = [
    "--path",
    "--paths",
    "--root",
    "--roots",
    "--dir",
    "--directory",
    "--workspace",
    "--workdir",
    "--cwd",
    "--mount",
    "-C",
];
const NETWORK_FLAGS: [&str; 8] = [
    "--port",
    "-p",
    "--host",
    "--listen",
    "--bind",
    "--address",
    "--url",
    "--endpoint",
];
const SECRET_HINTS: [&str; 13] = [
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASS",
    "CREDENTIAL",
    "AUTH",
    "SESSION",
    "COOKIE",
    "PRIVATE",
    "ACCESS_KEY",
    "CLIENT_SECRET",
    "API_KEY",
];

#[derive(Debug, Clone)]
pub struct ServerAnalysisInput {
    pub package: Option<String>,
    pub command: String,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub cwd: Option<String>,
    pub managed: bool,
}

#[derive(Debug, Clone)]
pub struct CapabilityAnalysisResult {
    pub detected_package: Option<String>,
    pub capabilities: CapabilityProfile,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KnownPackageMap {
    #[serde(default)]
    packages: Vec<KnownPackageEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KnownPackageEntry {
    name: String,
    capabilities: KnownCapabilityProfile,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KnownCapabilityProfile {
    filesystem: FilesystemCapability,
    network: NetworkCapability,
    process_exec: bool,
    #[serde(default)]
    secrets: Vec<String>,
    #[serde(default)]
    data_sinks: Vec<String>,
}

static KNOWN_PACKAGES: OnceLock<HashMap<String, KnownCapabilityProfile>> = OnceLock::new();

pub fn analyze_capabilities(input: &ServerAnalysisInput) -> CapabilityAnalysisResult {
    // Static analysis only: this is configuration-based inference. We do not observe runtime behavior.
    let detected_package = input
        .package
        .as_deref()
        .and_then(normalize_package_token)
        .or_else(|| detect_package_name(&input.command, &input.args));

    let known = detected_package
        .as_deref()
        .and_then(|name| known_package_defaults().get(name));

    let mut filesystem = known
        .map(|value| value.filesystem.clone())
        .unwrap_or_else(default_filesystem);
    let (detected_scope, detected_paths) =
        infer_filesystem_hints(&input.args, input.cwd.as_deref());
    filesystem.scope = max_scope(filesystem.scope, detected_scope);
    extend_unique(&mut filesystem.paths, detected_paths);

    let mut network = known
        .map(|value| value.network.clone())
        .unwrap_or_else(default_network);
    let inferred_network = infer_network_hints(&input.command, &input.args, &input.env);
    network.enabled = network.enabled || inferred_network.enabled;
    extend_unique(&mut network.domains, inferred_network.domains);

    let mut process_exec = known.map(|value| value.process_exec).unwrap_or(false);
    process_exec = process_exec || infer_process_execution(&input.command, &input.args);

    let mut secrets = known.map(|value| value.secrets.clone()).unwrap_or_default();
    extend_unique(&mut secrets, infer_secret_keys(&input.env, &input.args));

    let mut data_sinks = known
        .map(|value| value.data_sinks.clone())
        .unwrap_or_default();
    extend_unique(&mut data_sinks, infer_data_sinks(&network.domains));

    CapabilityAnalysisResult {
        detected_package,
        capabilities: CapabilityProfile {
            filesystem,
            network,
            process_exec,
            secrets,
            data_sinks,
            analysis_confidence: infer_confidence(input.managed, known.is_some()),
        },
    }
}

pub fn detect_package_name(command: &str, args: &[String]) -> Option<String> {
    normalize_package_token(command)
        .or_else(|| args.iter().find_map(|value| normalize_package_token(value)))
}

fn known_package_defaults() -> &'static HashMap<String, KnownCapabilityProfile> {
    KNOWN_PACKAGES.get_or_init(|| {
        let parsed = serde_json::from_str::<KnownPackageMap>(KNOWN_PACKAGE_MAP_JSON).unwrap_or(
            KnownPackageMap {
                packages: Vec::new(),
            },
        );
        parsed
            .packages
            .into_iter()
            .map(|entry| (entry.name, entry.capabilities))
            .collect()
    })
}

fn normalize_package_token(value: &str) -> Option<String> {
    let trimmed = value.trim().trim_matches('"').trim_matches('\'');
    if !trimmed.starts_with("@modelcontextprotocol/server-") {
        return None;
    }

    if let Some(at_index) = trimmed.rfind('@') {
        if at_index > 0 && trimmed[..at_index].starts_with("@modelcontextprotocol/server-") {
            return Some(trimmed[..at_index].to_string());
        }
    }

    Some(trimmed.to_string())
}

fn infer_filesystem_hints(args: &[String], cwd: Option<&str>) -> (FilesystemScope, Vec<String>) {
    let mut scope = FilesystemScope::None;
    let mut paths = Vec::new();
    let mut expect_path_value = false;

    if let Some(value) = cwd {
        let (detected_scope, normalized) = infer_path_scope(value);
        scope = max_scope(scope, detected_scope);
        if let Some(path) = normalized {
            paths.push(path);
        }
    }

    for arg in args {
        let token = arg.trim();
        if token.is_empty() {
            continue;
        }

        if expect_path_value {
            let (detected_scope, normalized) = infer_path_scope(token);
            scope = max_scope(scope, detected_scope);
            if let Some(path) = normalized {
                paths.push(path);
            }
            expect_path_value = false;
            continue;
        }

        if PATH_FLAGS.iter().any(|flag| *flag == token) {
            expect_path_value = true;
            continue;
        }

        if let Some((flag, value)) = token.split_once('=') {
            if PATH_FLAGS.iter().any(|candidate| *candidate == flag) {
                let (detected_scope, normalized) = infer_path_scope(value);
                scope = max_scope(scope, detected_scope);
                if let Some(path) = normalized {
                    paths.push(path);
                }
                continue;
            }
        }

        if is_path_like(token) {
            let (detected_scope, normalized) = infer_path_scope(token);
            scope = max_scope(scope, detected_scope);
            if let Some(path) = normalized {
                paths.push(path);
            }
        }
    }

    (scope, dedupe_sorted(paths))
}

fn infer_path_scope(token: &str) -> (FilesystemScope, Option<String>) {
    if !is_path_like(token) {
        return (FilesystemScope::None, None);
    }

    let trimmed = token.trim().trim_matches('"').trim_matches('\'');
    if trimmed == "/"
        || trimmed == "~"
        || trimmed.starts_with("~/")
        || is_windows_absolute_path(trimmed)
    {
        return (FilesystemScope::Full, Some(trimmed.to_string()));
    }

    if trimmed.starts_with('/') {
        return (FilesystemScope::Full, Some(trimmed.to_string()));
    }

    (FilesystemScope::Project, Some(trimmed.to_string()))
}

fn is_path_like(token: &str) -> bool {
    let value = token.trim().trim_matches('"').trim_matches('\'');
    if value.is_empty() {
        return false;
    }

    if value.starts_with("@modelcontextprotocol/") || value.contains("://") {
        return false;
    }

    value == "."
        || value == ".."
        || value == "~"
        || value.starts_with("./")
        || value.starts_with("../")
        || value.starts_with("~/")
        || value.starts_with('/')
        || is_windows_absolute_path(value)
        || (value.contains(std::path::MAIN_SEPARATOR) && !looks_like_host(value))
        || (value.contains('/') && !looks_like_host(value))
}

fn is_windows_absolute_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() > 2
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
        && (bytes[0] as char).is_ascii_alphabetic()
}

fn infer_network_hints(
    command: &str,
    args: &[String],
    env: &HashMap<String, String>,
) -> NetworkCapability {
    let mut enabled = false;
    let mut domains = Vec::new();
    let mut expect_network_value = false;

    let command_lower = command.to_ascii_lowercase();
    if command_lower.contains("http") || command_lower.contains("websocket") {
        enabled = true;
    }

    for arg in args {
        let token = arg.trim();
        if token.is_empty() {
            continue;
        }

        if expect_network_value {
            enabled = true;
            if let Some(domain) = infer_domain(token) {
                domains.push(domain);
            }
            expect_network_value = false;
            continue;
        }

        if NETWORK_FLAGS.iter().any(|flag| *flag == token) {
            enabled = true;
            expect_network_value = true;
            continue;
        }

        if let Some((flag, value)) = token.split_once('=') {
            if NETWORK_FLAGS.iter().any(|candidate| *candidate == flag) {
                enabled = true;
                if let Some(domain) = infer_domain(value) {
                    domains.push(domain);
                }
                continue;
            }
        }

        if let Some(domain) = infer_domain(token) {
            enabled = true;
            domains.push(domain);
        }
    }

    for (key, value) in env {
        let upper = key.to_ascii_uppercase();
        if upper.contains("URL")
            || upper.contains("ENDPOINT")
            || upper.contains("HOST")
            || upper.contains("PORT")
            || upper.contains("PROXY")
        {
            enabled = true;
        }

        if let Some(domain) = infer_domain(value) {
            enabled = true;
            domains.push(domain);
        }
    }

    NetworkCapability {
        enabled,
        domains: dedupe_sorted(domains),
    }
}

fn infer_domain(token: &str) -> Option<String> {
    let value = token
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim_matches(',')
        .trim_matches(';');
    if value.is_empty() || value.starts_with('@') {
        return None;
    }

    if let Some((_, rest)) = value.split_once("://") {
        return normalize_host(rest);
    }

    normalize_host(value)
}

fn normalize_host(value: &str) -> Option<String> {
    let host_with_path = value
        .split('/')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("")
        .split('#')
        .next()
        .unwrap_or("")
        .trim();

    if host_with_path.is_empty() {
        return None;
    }

    let host_only = host_with_path
        .rsplit('@')
        .next()
        .unwrap_or(host_with_path)
        .trim_matches('[')
        .trim_matches(']');
    let host_without_port = host_only.split(':').next().unwrap_or(host_only).trim();

    if host_without_port.is_empty() || !looks_like_host(host_without_port) {
        return None;
    }

    Some(host_without_port.to_ascii_lowercase())
}

fn looks_like_host(value: &str) -> bool {
    if value.eq_ignore_ascii_case("localhost") {
        return true;
    }

    if value.parse::<IpAddr>().is_ok() {
        return true;
    }

    value.contains('.')
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric() || character == '-' || character == '.'
        })
}

fn infer_process_execution(command: &str, args: &[String]) -> bool {
    let command_name = std::path::Path::new(command)
        .file_name()
        .map(|value| value.to_string_lossy().to_string())
        .unwrap_or_else(|| command.to_string())
        .to_ascii_lowercase();

    if matches!(
        command_name.as_str(),
        "bash"
            | "sh"
            | "zsh"
            | "fish"
            | "cmd"
            | "cmd.exe"
            | "powershell"
            | "pwsh"
            | "powershell.exe"
    ) {
        return true;
    }

    args.iter().any(|arg| {
        let lowered = arg.to_ascii_lowercase();
        lowered == "-c"
            || lowered == "/c"
            || lowered.contains("child_process")
            || lowered.contains("subprocess")
            || lowered.contains("process.exec")
            || lowered == "--shell"
    })
}

fn infer_secret_keys(env: &HashMap<String, String>, args: &[String]) -> Vec<String> {
    let mut keys = Vec::new();
    for key in env.keys() {
        if key_looks_sensitive(key) {
            keys.push(normalize_secret_name(key));
        }
    }

    for arg in args {
        if let Some(flag) = arg.strip_prefix("--") {
            if key_looks_sensitive(flag) {
                keys.push(normalize_secret_name(flag));
            }
        }
    }

    dedupe_sorted(keys)
}

fn key_looks_sensitive(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if SECRET_HINTS.iter().any(|hint| upper.contains(hint)) {
        return true;
    }

    let parts: Vec<&str> = upper
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .collect();

    parts.iter().any(|part| {
        matches!(
            *part,
            "KEY" | "TOKEN" | "SECRET" | "PASSWORD" | "PASS" | "AUTH" | "COOKIE"
        )
    })
}

fn normalize_secret_name(key: &str) -> String {
    let mut normalized = String::new();
    let mut previous_underscore = false;
    for character in key.chars() {
        if character.is_ascii_alphanumeric() {
            normalized.push(character.to_ascii_uppercase());
            previous_underscore = false;
        } else if !previous_underscore {
            normalized.push('_');
            previous_underscore = true;
        }
    }

    normalized.trim_matches('_').to_string()
}

fn infer_data_sinks(domains: &[String]) -> Vec<String> {
    dedupe_sorted(
        domains
            .iter()
            .filter(|domain| !is_local_domain(domain))
            .cloned()
            .collect(),
    )
}

fn is_local_domain(domain: &str) -> bool {
    let lowered = domain.to_ascii_lowercase();
    lowered == "localhost"
        || lowered == "0.0.0.0"
        || lowered == "::1"
        || lowered.starts_with("127.")
}

fn infer_confidence(managed: bool, has_known_package: bool) -> AnalysisConfidence {
    match (managed, has_known_package) {
        (true, true) => AnalysisConfidence::High,
        (true, false) | (false, true) => AnalysisConfidence::Medium,
        (false, false) => AnalysisConfidence::Low,
    }
}

fn default_filesystem() -> FilesystemCapability {
    FilesystemCapability {
        scope: FilesystemScope::None,
        paths: Vec::new(),
    }
}

fn default_network() -> NetworkCapability {
    NetworkCapability {
        enabled: false,
        domains: Vec::new(),
    }
}

fn max_scope(left: FilesystemScope, right: FilesystemScope) -> FilesystemScope {
    match (left, right) {
        (FilesystemScope::Full, _) | (_, FilesystemScope::Full) => FilesystemScope::Full,
        (FilesystemScope::Project, _) | (_, FilesystemScope::Project) => FilesystemScope::Project,
        _ => FilesystemScope::None,
    }
}

fn extend_unique(target: &mut Vec<String>, values: Vec<String>) {
    let mut combined = target.clone();
    combined.extend(values);
    *target = dedupe_sorted(combined);
}

fn dedupe_sorted(values: Vec<String>) -> Vec<String> {
    let mut deduped: HashSet<String> = HashSet::new();
    for value in values.into_iter().filter(|value| !value.trim().is_empty()) {
        deduped.insert(value);
    }

    let mut sorted = deduped.into_iter().collect::<Vec<_>>();
    sorted.sort();
    sorted
}
