use crate::{
    backend_error::{BackendError, BackendResult, ErrorCode},
    mcp_config_reader::{self, Client, InventoryResponse, Server},
    policy_engine, risk_scorer, sandbox_shim, static_analyzer,
};
use log::warn;
use serde::{Deserialize, Serialize};
use std::{
    collections::{hash_map::DefaultHasher, HashMap, HashSet},
    env, fs,
    hash::{Hash, Hasher},
    path::PathBuf,
};

const MANIFEST_VERSION: &str = "2";

#[derive(Debug, Default)]
struct ManifestValidationReport {
    warnings: Vec<String>,
    normalized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub version: String,
    #[serde(default)]
    pub servers: Vec<ManifestServer>,
}

impl Default for Manifest {
    fn default() -> Self {
        Self {
            version: MANIFEST_VERSION.to_string(),
            servers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestServer {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub runtime: String,
    pub managed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_path: Option<String>,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub clients: Vec<ManifestClient>,
    pub status: ManifestServerStatus,
    pub sandbox: SandboxConfig,
    pub capabilities: CapabilityProfile,
    pub risk_score: RiskScore,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ManifestClient {
    Claude,
    Cursor,
    Codex,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ManifestServerStatus {
    Enabled,
    Disabled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxConfig {
    pub enabled: bool,
    #[serde(default)]
    pub allowed_env_keys: Vec<String>,
    #[serde(default)]
    pub restrict_working_dir: Option<String>,
    pub block_network: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityProfile {
    pub filesystem: FilesystemCapability,
    pub network: NetworkCapability,
    pub process_exec: bool,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub data_sinks: Vec<String>,
    pub analysis_confidence: AnalysisConfidence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilesystemCapability {
    pub scope: FilesystemScope,
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FilesystemScope {
    None,
    Project,
    Full,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkCapability {
    pub enabled: bool,
    #[serde(default)]
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnalysisConfidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskScore {
    pub level: RiskLevel,
    #[serde(default)]
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyManagerState {
    #[serde(default)]
    disabled_servers: Vec<Server>,
}

pub fn read_inventory() -> InventoryResponse {
    match load_manifest() {
        Ok(manifest) => InventoryResponse {
            servers: enabled_servers_for_inventory(&manifest),
            errors: Vec::new(),
        },
        Err(error) => InventoryResponse {
            servers: Vec::new(),
            errors: vec![error],
        },
    }
}

pub fn read_servers_from_manifest() -> BackendResult<Vec<Server>> {
    let inventory = read_inventory();
    if let Some(error) = inventory.errors.first() {
        return Err(error.clone());
    }

    Ok(inventory.servers)
}

pub fn load_manifest() -> BackendResult<Manifest> {
    ensure_manifest_initialized()?;
    let mut manifest = read_manifest_from_disk()?;
    let report = validate_manifest(&mut manifest);

    for warning_message in &report.warnings {
        warn!("Manifest validation warning: {}", warning_message);
    }

    if report.normalized {
        if let Err(error) = write_manifest(&manifest) {
            warn!(
                "Manifest normalization changes could not be persisted: {}",
                error.message
            );
        }
    }

    Ok(manifest)
}

pub fn reset_manifest_from_runtime() -> BackendResult<Manifest> {
    let manifest = bootstrap_manifest();
    write_manifest(&manifest)?;
    Ok(manifest)
}

pub fn write_manifest(manifest: &Manifest) -> BackendResult<()> {
    let path = manifest_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| BackendError::io_error("create manifest directory", parent, &error))?;
    }

    let serialized = serde_json::to_string_pretty(manifest).map_err(|error| {
        BackendError::new(
            ErrorCode::State,
            format!("Failed to serialize manifest JSON: {}", error),
        )
        .with_path(path.to_string_lossy().to_string())
    })?;

    fs::write(&path, format!("{serialized}\n"))
        .map_err(|error| BackendError::io_error("write manifest", &path, &error))
}

pub fn managed_server_install_path(server_id: &str) -> BackendResult<PathBuf> {
    home_dir()
        .map(|home| home.join(".mcp-manager").join("servers").join(server_id))
        .ok_or_else(|| {
            BackendError::new(
                ErrorCode::State,
                "Unable to determine home directory for managed server install path",
            )
        })
}

pub fn manifest_server_matches(server: &ManifestServer, client: Client, name: &str) -> bool {
    if server.name != name {
        return false;
    }

    let target = client_to_manifest_client(client);
    server.clients.iter().any(|value| *value == target)
}

pub fn server_targets_client(server: &ManifestServer, client: Client) -> bool {
    let target = client_to_manifest_client(client);
    server.clients.iter().any(|value| *value == target)
}

pub fn new_managed_server(
    client: Client,
    name: String,
    command: String,
    args: Vec<String>,
) -> ManifestServer {
    ManifestServer {
        id: new_server_id(client, &name),
        name,
        package: None,
        version: None,
        runtime: infer_runtime(&command, &args),
        managed: true,
        install_path: None,
        command: command.trim().to_string(),
        args,
        env: HashMap::new(),
        cwd: None,
        clients: vec![client_to_manifest_client(client)],
        status: ManifestServerStatus::Enabled,
        sandbox: default_sandbox_config(),
        capabilities: default_capability_profile(),
        risk_score: default_risk_score(),
        approved_at: None,
        approved_by: None,
    }
}

fn ensure_manifest_initialized() -> BackendResult<()> {
    let path = manifest_path()?;
    if path.exists() {
        return Ok(());
    }

    let manifest = bootstrap_manifest();
    write_manifest(&manifest)
}

fn read_manifest_from_disk() -> BackendResult<Manifest> {
    let path = manifest_path()?;
    let content = fs::read_to_string(&path)
        .map_err(|error| BackendError::io_error("read manifest", &path, &error))?;

    if content.trim().is_empty() {
        return Ok(Manifest::default());
    }

    let mut manifest: Manifest = serde_json::from_str(&content).map_err(|error| {
        BackendError::new(
            ErrorCode::MalformedJson,
            format!("Failed to parse manifest {}: {}", path.display(), error),
        )
        .with_path(path.to_string_lossy().to_string())
    })?;

    if manifest.version.trim().is_empty() {
        manifest.version = MANIFEST_VERSION.to_string();
    }

    Ok(manifest)
}

fn bootstrap_manifest() -> Manifest {
    let inventory = mcp_config_reader::read_inventory();
    let disabled_servers = read_legacy_disabled_servers();

    let mut manifest_servers = Vec::new();
    let mut seen_identities = HashSet::new();

    for server in inventory.servers {
        let identity = identity_for(server.client, &server.name);
        if seen_identities.contains(&identity) {
            continue;
        }

        seen_identities.insert(identity);
        manifest_servers.push(build_manifest_server_from_runtime(
            &server,
            ManifestServerStatus::Enabled,
            false,
        ));
    }

    for server in disabled_servers {
        let identity = identity_for(server.client, &server.name);
        if seen_identities.contains(&identity) {
            continue;
        }

        seen_identities.insert(identity);
        manifest_servers.push(build_manifest_server_from_runtime(
            &server,
            ManifestServerStatus::Disabled,
            true,
        ));
    }

    Manifest {
        version: MANIFEST_VERSION.to_string(),
        servers: manifest_servers,
    }
}

fn build_manifest_server_from_runtime(
    server: &Server,
    status: ManifestServerStatus,
    managed: bool,
) -> ManifestServer {
    let command = server.command.clone().unwrap_or_default();
    let mut manifest_server = ManifestServer {
        id: new_server_id(server.client, &server.name),
        name: server.name.clone(),
        package: None,
        version: None,
        runtime: infer_runtime(&command, &server.args),
        managed,
        install_path: None,
        command,
        args: server.args.clone(),
        env: server.env.clone(),
        cwd: server.cwd.clone(),
        clients: vec![client_to_manifest_client(server.client)],
        status,
        sandbox: default_sandbox_config(),
        capabilities: default_capability_profile(),
        risk_score: default_risk_score(),
        approved_at: None,
        approved_by: None,
    };
    refresh_server_security_data(&mut manifest_server);
    manifest_server
}

fn enabled_servers_for_inventory(manifest: &Manifest) -> Vec<Server> {
    let mut servers = Vec::new();

    for entry in &manifest.servers {
        if entry.status != ManifestServerStatus::Enabled {
            continue;
        }

        for client in &entry.clients {
            let Some(mapped_client) = manifest_client_to_client(*client) else {
                continue;
            };

            let command = if entry.command.trim().is_empty() {
                None
            } else {
                Some(entry.command.clone())
            };
            let policy_violations = policy_engine::evaluate_server(entry);
            let policy_violation_count = policy_violations.len();
            let policy_max_severity = policy_engine::highest_severity(&policy_violations)
                .map(policy_engine::severity_label)
                .map(str::to_string);
            let mut sandbox_shim_ready = None;
            let mut sandbox_shim_issue = None;

            if entry.managed && entry.sandbox.enabled {
                match sandbox_shim::diagnose_shim(&entry.id) {
                    Ok(diagnostic) => match diagnostic.status {
                        sandbox_shim::ShimDiagnosticStatus::Ready => {
                            sandbox_shim_ready = Some(true);
                        }
                        sandbox_shim::ShimDiagnosticStatus::Missing
                        | sandbox_shim::ShimDiagnosticStatus::Corrupt => {
                            sandbox_shim_ready = Some(false);
                            sandbox_shim_issue = Some(diagnostic.summary);
                        }
                    },
                    Err(error) => {
                        sandbox_shim_ready = Some(false);
                        sandbox_shim_issue =
                            Some(format!("Sandbox shim validation failed: {}", error.message));
                    }
                }
            }

            servers.push(Server {
                name: entry.name.clone(),
                client: mapped_client,
                managed: entry.managed,
                command,
                args: entry.args.clone(),
                env: entry.env.clone(),
                cwd: entry.cwd.clone(),
                config_path: target_config_path(mapped_client)
                    .map(|path| path.to_string_lossy().to_string())
                    .unwrap_or_default(),
                risk_level: Some(risk_level_label(entry.risk_score.level).to_string()),
                network_enabled: Some(entry.capabilities.network.enabled),
                filesystem_scope: Some(
                    filesystem_scope_label(entry.capabilities.filesystem.scope).to_string(),
                ),
                policy_violation_count: Some(policy_violation_count),
                policy_max_severity,
                sandbox_enabled: Some(entry.sandbox.enabled),
                sandbox_shim_ready,
                sandbox_shim_issue,
            });
        }
    }

    servers
}

fn target_config_path(client: Client) -> Option<PathBuf> {
    mcp_config_reader::find_existing_config_path(client)
        .or_else(|| mcp_config_reader::default_config_path(client))
}

fn read_legacy_disabled_servers() -> Vec<Server> {
    let Some(path) = legacy_state_path() else {
        return Vec::new();
    };

    if !path.exists() {
        return Vec::new();
    }

    let content = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(_) => return Vec::new(),
    };

    if content.trim().is_empty() {
        return Vec::new();
    }

    serde_json::from_str::<LegacyManagerState>(&content)
        .map(|state| state.disabled_servers)
        .unwrap_or_default()
}

fn legacy_state_path() -> Option<PathBuf> {
    home_dir().map(|home| home.join(".mcp-manager").join("state.json"))
}

fn manifest_path() -> BackendResult<PathBuf> {
    home_dir()
        .map(|home| home.join(".mcp-manager").join("manifest.json"))
        .ok_or_else(|| {
            BackendError::new(
                ErrorCode::State,
                "Unable to determine home directory for manifest storage",
            )
        })
}

fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("USERPROFILE").map(PathBuf::from))
}

fn identity_for(client: Client, name: &str) -> String {
    format!("{}::{}", client.as_code(), name)
}

fn client_to_manifest_client(client: Client) -> ManifestClient {
    match client {
        Client::ClaudeDesktop => ManifestClient::Claude,
        Client::Cursor => ManifestClient::Cursor,
        Client::Codex => ManifestClient::Codex,
    }
}

fn manifest_client_to_client(client: ManifestClient) -> Option<Client> {
    match client {
        ManifestClient::Claude => Some(Client::ClaudeDesktop),
        ManifestClient::Cursor => Some(Client::Cursor),
        ManifestClient::Codex => Some(Client::Codex),
    }
}

fn new_server_id(client: Client, name: &str) -> String {
    let mut hasher = DefaultHasher::new();
    client.as_code().hash(&mut hasher);
    name.hash(&mut hasher);
    let suffix = hasher.finish();

    format!("{}-{}-{:x}", client.as_code(), slugify(name), suffix)
}

fn slugify(input: &str) -> String {
    let slug = input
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
        .to_string();

    if slug.is_empty() {
        "server".to_string()
    } else {
        slug
    }
}

fn infer_runtime(command: &str, args: &[String]) -> String {
    let lowered_command = command.to_ascii_lowercase();
    if lowered_command.contains("python")
        || args
            .iter()
            .any(|value| value.to_ascii_lowercase().ends_with(".py"))
    {
        return "python".to_string();
    }

    if lowered_command.contains("node")
        || lowered_command.contains("npm")
        || lowered_command.contains("npx")
        || args.iter().any(|value| {
            let lowered = value.to_ascii_lowercase();
            lowered.ends_with(".js")
                || lowered.ends_with(".cjs")
                || lowered.ends_with(".mjs")
                || lowered.ends_with(".ts")
        })
    {
        return "node".to_string();
    }

    "unknown".to_string()
}

fn default_sandbox_config() -> SandboxConfig {
    SandboxConfig {
        enabled: false,
        allowed_env_keys: Vec::new(),
        restrict_working_dir: None,
        block_network: false,
    }
}

fn default_capability_profile() -> CapabilityProfile {
    CapabilityProfile {
        filesystem: FilesystemCapability {
            scope: FilesystemScope::None,
            paths: Vec::new(),
        },
        network: NetworkCapability {
            enabled: false,
            domains: Vec::new(),
        },
        process_exec: false,
        secrets: Vec::new(),
        data_sinks: Vec::new(),
        analysis_confidence: AnalysisConfidence::Low,
    }
}

fn default_risk_score() -> RiskScore {
    RiskScore {
        level: RiskLevel::Low,
        reasons: Vec::new(),
    }
}

fn validate_manifest(manifest: &mut Manifest) -> ManifestValidationReport {
    let mut report = ManifestValidationReport::default();

    if manifest.version.trim() != MANIFEST_VERSION {
        report.warnings.push(format!(
            "Manifest version '{}' is not supported. Normalized to '{}'.",
            manifest.version, MANIFEST_VERSION
        ));
        manifest.version = MANIFEST_VERSION.to_string();
        report.normalized = true;
    }

    let mut seen_ids = HashSet::new();
    for (index, server) in manifest.servers.iter_mut().enumerate() {
        let server_before = serde_json::to_string(server).unwrap_or_default();

        server.id = server.id.trim().to_string();
        server.name = server.name.trim().to_string();
        server.command = server.command.trim().to_string();
        server.runtime = server.runtime.trim().to_string();
        server.args = server
            .args
            .iter()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .collect();
        server.sandbox.allowed_env_keys =
            sorted_unique_strings(server.sandbox.allowed_env_keys.clone());

        let normalized_restrict = server
            .sandbox
            .restrict_working_dir
            .as_ref()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        if server.sandbox.restrict_working_dir != normalized_restrict {
            server.sandbox.restrict_working_dir = normalized_restrict;
            report.normalized = true;
        }

        if server.id.is_empty() {
            server.id = fallback_server_id(server, index);
            report.warnings.push(format!(
                "Server '{}' had an empty id. Assigned '{}'.",
                server.name, server.id
            ));
            report.normalized = true;
        }

        if server.name.is_empty() {
            server.name = format!("unnamed-server-{}", index + 1);
            report.warnings.push(format!(
                "A manifest server had an empty name. Assigned '{}'.",
                server.name
            ));
            report.normalized = true;
        }

        if server.runtime.is_empty() {
            server.runtime = infer_runtime(&server.command, &server.args);
            report.warnings.push(format!(
                "Server '{}' had empty runtime. Inferred '{}'.",
                server.name, server.runtime
            ));
            report.normalized = true;
        }

        if !seen_ids.insert(server.id.clone()) {
            let base = server.id.clone();
            let mut suffix = 2usize;
            while !seen_ids.insert(format!("{base}-{suffix}")) {
                suffix += 1;
            }
            server.id = format!("{base}-{suffix}");
            report.warnings.push(format!(
                "Duplicate server id detected. Renamed duplicate '{}' to '{}'.",
                base, server.id
            ));
            report.normalized = true;
        }

        if server.clients.is_empty() {
            report.warnings.push(format!(
                "Server '{}' has no target clients and will not sync to output configs.",
                server.name
            ));
        }

        if server.status == ManifestServerStatus::Enabled && server.command.is_empty() {
            report.warnings.push(format!(
                "Enabled server '{}' has an empty command and may fail health/config actions.",
                server.name
            ));
        }

        if !server.managed && server.sandbox.enabled {
            report.warnings.push(format!(
                "Server '{}' is external with sandbox enabled. Disabled sandbox because shim enforcement only applies to managed servers.",
                server.name
            ));
            server.sandbox.enabled = false;
            report.normalized = true;
        }

        let initial_coverage = sandbox_shim::classify_coverage(server);
        if server.sandbox.enabled
            && initial_coverage.level == sandbox_shim::SandboxCoverageLevel::NotAvailable
        {
            report.warnings.push(format!(
                "Server '{}' has sandbox enabled but coverage is not available. Disabled sandbox.",
                server.name
            ));
            server.sandbox.enabled = false;
            report.normalized = true;
        }

        let configured_env_keys = server.env.keys().cloned().collect::<HashSet<_>>();
        let invalid_allowed = server
            .sandbox
            .allowed_env_keys
            .iter()
            .filter(|key| !configured_env_keys.contains(*key))
            .cloned()
            .collect::<Vec<_>>();
        if !invalid_allowed.is_empty() {
            report.warnings.push(format!(
                "Server '{}' allowedEnvKeys contained unconfigured keys: {}. Removed.",
                server.name,
                invalid_allowed.join(", ")
            ));
            server
                .sandbox
                .allowed_env_keys
                .retain(|key| configured_env_keys.contains(key));
            report.normalized = true;
        }

        if refresh_server_security_data(server) {
            report.warnings.push(format!(
                "Server '{}' capability/risk metadata was refreshed during validation.",
                server.name
            ));
            report.normalized = true;
        }

        let coverage = sandbox_shim::classify_coverage(server);
        if !server.managed || !server.sandbox.enabled {
            match sandbox_shim::installed_shim_path(&server.id) {
                Ok(Some(_path)) => {
                    report.warnings.push(format!(
                        "Server '{}' has a shim file present while sandbox is inactive or unmanaged.",
                        server.name
                    ));
                }
                Ok(None) => {}
                Err(error) => {
                    report.warnings.push(format!(
                        "Unable to evaluate shim consistency for '{}': {}",
                        server.name, error.message
                    ));
                }
            }
        } else if coverage.level != sandbox_shim::SandboxCoverageLevel::NotAvailable {
            match sandbox_shim::diagnose_shim(&server.id) {
                Ok(diagnostic)
                    if diagnostic.status != sandbox_shim::ShimDiagnosticStatus::Ready =>
                {
                    report.warnings.push(format!(
                        "Server '{}' has sandbox enabled but shim is not ready: {}",
                        server.name, diagnostic.summary
                    ));
                }
                Ok(_diagnostic) => {}
                Err(error) => {
                    report.warnings.push(format!(
                        "Unable to evaluate shim consistency for '{}': {}",
                        server.name, error.message
                    ));
                }
            }
        }

        if policy_engine::evaluate_server(server).is_empty()
            && server.risk_score.level == RiskLevel::High
        {
            report.warnings.push(format!(
                "Server '{}' is high-risk but policy evaluation returned no violations.",
                server.name
            ));
        }

        let server_after = serde_json::to_string(server).unwrap_or_default();
        if server_before != server_after {
            report.normalized = true;
        }
    }

    report
}

fn refresh_server_security_data(server: &mut ManifestServer) -> bool {
    let previous_package = server.package.clone();
    let previous_capabilities =
        serde_json::to_string(&server.capabilities).unwrap_or_else(|_| String::new());
    let previous_risk = serde_json::to_string(&server.risk_score).unwrap_or_else(|_| String::new());

    let package_hint = static_analyzer::detect_package_name(&server.command, &server.args)
        .or_else(|| server.package.clone());
    let analysis_input = static_analyzer::ServerAnalysisInput {
        package: package_hint,
        command: server.command.clone(),
        args: server.args.clone(),
        env: server.env.clone(),
        cwd: server.cwd.clone(),
        managed: server.managed,
    };
    let analysis = static_analyzer::analyze_capabilities(&analysis_input);
    let next_package = analysis
        .detected_package
        .or_else(|| previous_package.clone());

    server.package = next_package.clone();
    server.capabilities = analysis.capabilities;
    server.risk_score = risk_scorer::score_capabilities(&server.capabilities);

    let current_capabilities =
        serde_json::to_string(&server.capabilities).unwrap_or_else(|_| String::new());
    let current_risk = serde_json::to_string(&server.risk_score).unwrap_or_else(|_| String::new());

    current_capabilities != previous_capabilities
        || current_risk != previous_risk
        || next_package != previous_package
}

fn fallback_server_id(server: &ManifestServer, index: usize) -> String {
    let client_code = server
        .clients
        .first()
        .map(|client| match client {
            ManifestClient::Claude => "claude",
            ManifestClient::Cursor => "cursor",
            ManifestClient::Codex => "codex",
        })
        .unwrap_or("server");
    format!("{client_code}-{}-{}", slugify(&server.name), index + 1)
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

fn risk_level_label(level: RiskLevel) -> &'static str {
    match level {
        RiskLevel::Low => "low",
        RiskLevel::Medium => "medium",
        RiskLevel::High => "high",
    }
}

fn filesystem_scope_label(scope: FilesystemScope) -> &'static str {
    match scope {
        FilesystemScope::None => "none",
        FilesystemScope::Project => "project",
        FilesystemScope::Full => "full",
    }
}
