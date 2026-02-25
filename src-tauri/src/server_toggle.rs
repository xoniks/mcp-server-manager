use crate::{
    backend_error::{BackendError, BackendResult, ErrorCode},
    managed_installer,
    manifest_store::{
        self, AnalysisConfidence, CapabilityProfile, Manifest, ManifestClient, ManifestServer,
        ManifestServerStatus, RiskLevel, RiskScore,
    },
    mcp_config_reader::Client,
    output_engine, policy_engine, risk_scorer, sandbox_shim, static_analyzer,
};
use serde::Serialize;
use std::{
    collections::{hash_map::DefaultHasher, HashMap},
    hash::{Hash, Hasher},
    sync::{Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

const APPROVAL_TOKEN_TTL_SECONDS: u64 = 10 * 60;

#[derive(Debug, Clone)]
struct PendingApprovalEntry {
    client: Client,
    name: String,
    command: String,
    args: Vec<String>,
    expires_at_unix: u64,
}

static PENDING_APPROVALS: OnceLock<Mutex<HashMap<String, PendingApprovalEntry>>> = OnceLock::new();

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingServerAssessment {
    pub name: String,
    pub client: Client,
    pub command: String,
    pub args: Vec<String>,
    pub approval_token: String,
    pub approval_expires_at_unix: u64,
    pub capabilities: CapabilityProfile,
    pub risk_score: RiskScore,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerEnvironmentDetails {
    pub name: String,
    pub client: Client,
    pub managed: bool,
    pub policy_violations: Vec<policy_engine::PolicyViolation>,
    pub sandbox_enabled: bool,
    pub sandbox_restrict_working_dir: Option<String>,
    pub sandbox_block_network: bool,
    pub sandbox_coverage: sandbox_shim::SandboxCoverage,
    pub shim_path: Option<String>,
    pub shim_exists: bool,
    pub shim_missing_warning: Option<String>,
    pub configured_env_keys: Vec<String>,
    pub configured_secret_keys: Vec<String>,
    pub allowed_env_keys: Vec<String>,
    pub runtime_env_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedConversionResult {
    pub name: String,
    pub client: Client,
    pub managed: bool,
    pub install_path: String,
    pub risk_level: String,
    pub analysis_confidence: String,
    pub synced_clients: Vec<String>,
}

pub fn disable_server(client: Client, name: String) -> BackendResult<String> {
    let mut manifest = manifest_store::load_manifest()?;
    let server = manifest
        .servers
        .iter_mut()
        .find(|entry| {
            manifest_store::manifest_server_matches(entry, client, &name)
                && entry.status == ManifestServerStatus::Enabled
        })
        .ok_or_else(|| not_found_in_status(client, &name, "enabled"))?;

    server.status = ManifestServerStatus::Disabled;
    manifest_store::write_manifest(&manifest)?;
    output_engine::sync_client_configs_from_manifest(&manifest)?;

    Ok(format!(
        "Disabled server '{}' for {}",
        name,
        client.as_label()
    ))
}

pub fn enable_server(client: Client, name: String) -> BackendResult<String> {
    let mut manifest = manifest_store::load_manifest()?;
    let server = manifest
        .servers
        .iter_mut()
        .find(|entry| {
            manifest_store::manifest_server_matches(entry, client, &name)
                && entry.status == ManifestServerStatus::Disabled
        })
        .ok_or_else(|| not_found_in_status(client, &name, "disabled"))?;

    if server.command.trim().is_empty() {
        return Err(BackendError::new(
            ErrorCode::EmptyCommand,
            format!("Cannot enable server '{}': command is empty", server.name),
        )
        .with_client(client.as_code().to_string())
        .with_server_name(server.name.clone()));
    }

    server.status = ManifestServerStatus::Enabled;
    manifest_store::write_manifest(&manifest)?;
    output_engine::sync_client_configs_from_manifest(&manifest)?;

    Ok(format!(
        "Enabled server '{}' for {}",
        name,
        client.as_label()
    ))
}

pub fn remove_server(client: Client, name: String, confirmed: bool) -> BackendResult<String> {
    if !confirmed {
        return Err(BackendError::new(
            ErrorCode::Validation,
            "Remove operation requires confirmation. Re-run with confirmed=true to proceed.",
        )
        .with_client(client.as_code().to_string())
        .with_server_name(name));
    }

    let mut manifest = manifest_store::load_manifest()?;
    let removed_ids = manifest
        .servers
        .iter()
        .filter(|entry| manifest_store::manifest_server_matches(entry, client, &name))
        .map(|entry| entry.id.clone())
        .collect::<Vec<_>>();
    let before = manifest.servers.len();
    manifest
        .servers
        .retain(|entry| !manifest_store::manifest_server_matches(entry, client, &name));

    if before == manifest.servers.len() {
        return Err(BackendError::new(
            ErrorCode::NotFound,
            format!(
                "Server '{}' was not found in manifest for {}",
                name,
                client.as_label()
            ),
        )
        .with_client(client.as_code().to_string())
        .with_server_name(name));
    }

    for server_id in &removed_ids {
        sandbox_shim::remove_shim(server_id)?;
    }

    manifest_store::write_manifest(&manifest)?;
    output_engine::sync_client_configs_from_manifest(&manifest)?;

    Ok(format!(
        "Removed server '{}' for {}",
        name,
        client.as_label()
    ))
}

pub fn add_server(
    client: Client,
    name: String,
    command: String,
    args: Vec<String>,
    approved_at: Option<String>,
    approved_by: Option<String>,
    approval_token: Option<String>,
) -> BackendResult<String> {
    validate_add_payload(client, &name, &command)?;
    let approved_at = normalize_optional_text(approved_at);
    let approved_by = normalize_optional_text(approved_by);
    let approval_token = normalize_optional_text(approval_token);
    validate_approval_payload(
        client,
        &name,
        &command,
        &args,
        approved_at.as_deref(),
        approved_by.as_deref(),
        approval_token.as_deref(),
    )?;

    let mut manifest = manifest_store::load_manifest()?;
    upsert_server(
        &mut manifest,
        client,
        name.clone(),
        command,
        args,
        approved_at,
        approved_by,
    )?;

    manifest_store::write_manifest(&manifest)?;
    output_engine::sync_client_configs_from_manifest(&manifest)?;

    Ok(format!(
        "Added server '{}' to {} config",
        name,
        client.as_label()
    ))
}

pub fn preview_server_add(
    client: Client,
    name: String,
    command: String,
    args: Vec<String>,
) -> BackendResult<PendingServerAssessment> {
    validate_add_payload(client, &name, &command)?;

    let mut preview = manifest_store::new_managed_server(client, name.clone(), command, args);
    reanalyze_server(&mut preview);
    let (approval_token, approval_expires_at_unix) =
        issue_approval_token(client, &preview.name, &preview.command, &preview.args)?;

    Ok(PendingServerAssessment {
        name,
        client,
        command: preview.command,
        args: preview.args,
        approval_token,
        approval_expires_at_unix,
        capabilities: preview.capabilities,
        risk_score: preview.risk_score,
    })
}

pub fn rescan_server(client: Client, name: String) -> BackendResult<String> {
    let mut manifest = manifest_store::load_manifest()?;
    let server = manifest
        .servers
        .iter_mut()
        .find(|entry| manifest_store::manifest_server_matches(entry, client, &name))
        .ok_or_else(|| not_found_in_status(client, &name, "manifest"))?;

    reanalyze_server(server);
    manifest_store::write_manifest(&manifest)?;

    Ok(format!(
        "Rescanned server '{}' for {}",
        name,
        client.as_label()
    ))
}

pub fn convert_server_to_managed(
    client: Client,
    name: String,
) -> BackendResult<ManagedConversionResult> {
    let mut manifest = manifest_store::load_manifest()?;
    let target_index = manifest
        .servers
        .iter()
        .position(|entry| manifest_store::manifest_server_matches(entry, client, &name))
        .ok_or_else(|| not_found_in_status(client, &name, "manifest"))?;

    {
        let server = manifest
            .servers
            .get(target_index)
            .ok_or_else(|| not_found_in_status(client, &name, "manifest"))?;

        if server.managed {
            return Err(BackendError::new(
                ErrorCode::Validation,
                format!("Server '{}' is already managed", server.name),
            )
            .with_client(client.as_code().to_string())
            .with_server_name(server.name.clone()));
        }

        if server.command.trim().is_empty() {
            return Err(BackendError::new(
                ErrorCode::EmptyCommand,
                format!("Cannot convert server '{}': command is empty", server.name),
            )
            .with_client(client.as_code().to_string())
            .with_server_name(server.name.clone()));
        }
    }

    let install_result = {
        let server = manifest
            .servers
            .get(target_index)
            .ok_or_else(|| not_found_in_status(client, &name, "manifest"))?;
        let install_path = manifest_store::managed_server_install_path(&server.id)?;
        managed_installer::reinstall_external_server(server, &install_path)?
    };

    let server = manifest
        .servers
        .get_mut(target_index)
        .ok_or_else(|| not_found_in_status(client, &name, "manifest"))?;
    server.install_path = Some(install_result.install_path.clone());
    server.command = install_result.command;
    server.args = install_result.args;
    server.package = install_result.package;
    server.version = install_result.version;
    server.runtime = install_result.runtime;
    server.managed = true;
    reanalyze_server(server);
    reconcile_sandbox_shim(server)?;

    let result = ManagedConversionResult {
        name: server.name.clone(),
        client,
        managed: server.managed,
        install_path: install_result.install_path,
        risk_level: risk_level_label(server.risk_score.level).to_string(),
        analysis_confidence: analysis_confidence_label(server.capabilities.analysis_confidence)
            .to_string(),
        synced_clients: manifest_client_codes(&server.clients),
    };

    manifest_store::write_manifest(&manifest)?;
    output_engine::sync_client_configs_from_manifest(&manifest)?;

    Ok(result)
}

pub fn reset_manifest() -> BackendResult<String> {
    let manifest = manifest_store::reset_manifest_from_runtime()?;

    let external_count = manifest
        .servers
        .iter()
        .filter(|server| !server.managed)
        .count();
    let managed_count = manifest.servers.len().saturating_sub(external_count);
    let mut message = format!(
        "Manifest reset complete. Imported {} servers (managed: {}, external: {}).",
        manifest.servers.len(),
        managed_count,
        external_count
    );

    if let Err(error) = output_engine::sync_client_configs_from_manifest(&manifest) {
        message.push_str(&format!(" Config sync warning: {}", error.message));
    }

    Ok(message)
}

pub fn set_server_sandbox_config(
    client: Client,
    name: String,
    enabled: bool,
    restrict_working_dir: Option<String>,
    block_network: bool,
) -> BackendResult<String> {
    let mut manifest = manifest_store::load_manifest()?;
    let server = manifest
        .servers
        .iter_mut()
        .find(|entry| manifest_store::manifest_server_matches(entry, client, &name))
        .ok_or_else(|| not_found_in_status(client, &name, "manifest"))?;

    if !server.managed {
        return Err(BackendError::new(
            ErrorCode::Validation,
            format!(
                "Sandbox mode can only be enabled on managed servers. '{}' is external.",
                server.name
            ),
        )
        .with_client(client.as_code().to_string())
        .with_server_name(server.name.clone()));
    }

    let normalized_restrict = normalize_optional_text(restrict_working_dir);
    let coverage = sandbox_shim::classify_coverage(server);
    if enabled && coverage.level == sandbox_shim::SandboxCoverageLevel::NotAvailable {
        return Err(BackendError::new(
            ErrorCode::Validation,
            format!(
                "Sandbox mode is not available for '{}': {}",
                server.name, coverage.explanation
            ),
        )
        .with_client(client.as_code().to_string())
        .with_server_name(server.name.clone()));
    }

    server.sandbox.enabled = enabled;
    server.sandbox.restrict_working_dir = normalized_restrict;
    server.sandbox.block_network = block_network;
    reconcile_sandbox_shim(server)?;
    let server_name = server.name.clone();

    manifest_store::write_manifest(&manifest)?;
    output_engine::sync_client_configs_from_manifest(&manifest)?;

    Ok(format!(
        "{} sandbox mode for '{}' on {}",
        if enabled { "Enabled" } else { "Disabled" },
        server_name,
        client.as_label()
    ))
}

pub fn regenerate_server_sandbox_shim(client: Client, name: String) -> BackendResult<String> {
    let manifest = manifest_store::load_manifest()?;
    let server = manifest
        .servers
        .iter()
        .find(|entry| manifest_store::manifest_server_matches(entry, client, &name))
        .ok_or_else(|| not_found_in_status(client, &name, "manifest"))?;

    if !server.managed {
        return Err(BackendError::new(
            ErrorCode::Validation,
            format!(
                "Cannot regenerate sandbox shim for unmanaged server '{}'",
                server.name
            ),
        )
        .with_client(client.as_code().to_string())
        .with_server_name(server.name.clone()));
    }

    if !server.sandbox.enabled {
        return Err(BackendError::new(
            ErrorCode::Validation,
            format!(
                "Sandbox mode is disabled for '{}'; enable it before regenerating shim",
                server.name
            ),
        )
        .with_client(client.as_code().to_string())
        .with_server_name(server.name.clone()));
    }

    let coverage = sandbox_shim::classify_coverage(server);
    if coverage.level == sandbox_shim::SandboxCoverageLevel::NotAvailable {
        return Err(BackendError::new(
            ErrorCode::Validation,
            format!(
                "Sandbox shim is not available for '{}': {}",
                server.name, coverage.explanation
            ),
        )
        .with_client(client.as_code().to_string())
        .with_server_name(server.name.clone()));
    }

    let shim_path = sandbox_shim::install_shim(server)?;
    output_engine::sync_client_configs_from_manifest(&manifest)?;

    Ok(format!(
        "Regenerated sandbox shim for '{}' at {}",
        server.name,
        shim_path.to_string_lossy()
    ))
}

pub fn read_server_environment(
    client: Client,
    name: String,
) -> BackendResult<ServerEnvironmentDetails> {
    let manifest = manifest_store::load_manifest()?;
    let server = manifest
        .servers
        .iter()
        .find(|entry| manifest_store::manifest_server_matches(entry, client, &name))
        .ok_or_else(|| not_found_in_status(client, &name, "manifest"))?;

    let configured_env_keys = sorted_unique_strings(server.env.keys().cloned());
    let configured_secret_keys = sorted_unique_strings(server.capabilities.secrets.clone());
    let allowed_env_keys = sorted_unique_strings(server.sandbox.allowed_env_keys.clone());
    let runtime_env_keys = if server.sandbox.enabled {
        configured_env_keys
            .iter()
            .filter(|key| allowed_env_keys.contains(*key))
            .cloned()
            .collect()
    } else {
        configured_env_keys.clone()
    };
    let policy_violations = policy_engine::evaluate_server(server);
    let sandbox_coverage = sandbox_shim::classify_coverage(server);
    let shim_path = if server.managed {
        Some(
            sandbox_shim::shim_path(&server.id)?
                .to_string_lossy()
                .to_string(),
        )
    } else {
        None
    };
    let shim_exists = if server.managed {
        sandbox_shim::installed_shim_path(&server.id)?.is_some()
    } else {
        false
    };
    let shim_missing_warning = if server.sandbox.enabled
        && server.managed
        && sandbox_coverage.level != sandbox_shim::SandboxCoverageLevel::NotAvailable
    {
        match sandbox_shim::diagnose_shim(&server.id) {
            Ok(diagnostic) if diagnostic.status != sandbox_shim::ShimDiagnosticStatus::Ready => {
                Some(diagnostic.summary)
            }
            Ok(_diagnostic) => None,
            Err(error) => Some(format!("Sandbox shim validation failed: {}", error.message)),
        }
    } else {
        None
    };

    Ok(ServerEnvironmentDetails {
        name: server.name.clone(),
        client,
        managed: server.managed,
        policy_violations,
        sandbox_enabled: server.sandbox.enabled,
        sandbox_restrict_working_dir: server.sandbox.restrict_working_dir.clone(),
        sandbox_block_network: server.sandbox.block_network,
        sandbox_coverage,
        shim_path,
        shim_exists,
        shim_missing_warning,
        configured_env_keys,
        configured_secret_keys,
        allowed_env_keys,
        runtime_env_keys,
    })
}

pub fn set_server_env_whitelist(
    client: Client,
    name: String,
    key: String,
    allowed: bool,
) -> BackendResult<String> {
    let normalized_key = key.trim().to_string();
    if normalized_key.is_empty() {
        return Err(
            BackendError::new(ErrorCode::Validation, "Environment key must not be empty")
                .with_client(client.as_code().to_string())
                .with_server_name(name),
        );
    }

    let mut manifest = manifest_store::load_manifest()?;
    let server = manifest
        .servers
        .iter_mut()
        .find(|entry| manifest_store::manifest_server_matches(entry, client, &name))
        .ok_or_else(|| not_found_in_status(client, &name, "manifest"))?;

    if !server.env.contains_key(&normalized_key) {
        return Err(BackendError::new(
            ErrorCode::Validation,
            format!(
                "Environment key '{}' is not configured on '{}'",
                normalized_key, name
            ),
        )
        .with_client(client.as_code().to_string())
        .with_server_name(name));
    }

    if allowed {
        server.sandbox.allowed_env_keys.push(normalized_key.clone());
        server.sandbox.allowed_env_keys =
            sorted_unique_strings(server.sandbox.allowed_env_keys.clone());
    } else {
        server
            .sandbox
            .allowed_env_keys
            .retain(|value| value != &normalized_key);
    }
    reconcile_sandbox_shim(server)?;

    manifest_store::write_manifest(&manifest)?;
    output_engine::sync_client_configs_from_manifest(&manifest)?;

    Ok(format!(
        "{} environment key '{}' for '{}'",
        if allowed { "Allowed" } else { "Blocked" },
        normalized_key,
        name
    ))
}

fn upsert_server(
    manifest: &mut Manifest,
    client: Client,
    name: String,
    command: String,
    args: Vec<String>,
    approved_at: Option<String>,
    approved_by: Option<String>,
) -> BackendResult<()> {
    if let Some(existing) = manifest
        .servers
        .iter_mut()
        .find(|entry| manifest_store::manifest_server_matches(entry, client, &name))
    {
        if existing.status == ManifestServerStatus::Enabled {
            return Err(BackendError::new(
                ErrorCode::Validation,
                format!("Server '{}' already exists for {}", name, client.as_label()),
            )
            .with_client(client.as_code().to_string())
            .with_server_name(name));
        }

        existing.command = command.trim().to_string();
        existing.args = args;
        existing.env.clear();
        existing.cwd = None;
        existing.managed = true;
        existing.status = ManifestServerStatus::Enabled;
        existing.approved_at = approved_at;
        existing.approved_by = approved_by;
        reanalyze_server(existing);
        reconcile_sandbox_shim(existing)?;
    } else {
        let mut server = manifest_store::new_managed_server(client, name, command, args);
        server.approved_at = approved_at;
        server.approved_by = approved_by;
        reanalyze_server(&mut server);
        reconcile_sandbox_shim(&server)?;
        manifest.servers.push(server);
    }

    Ok(())
}

fn reanalyze_server(server: &mut ManifestServer) {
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
    server.package = analysis.detected_package;
    server.capabilities = analysis.capabilities;
    server.risk_score = risk_scorer::score_capabilities(&server.capabilities);
}

fn reconcile_sandbox_shim(server: &ManifestServer) -> BackendResult<()> {
    if !server.managed || !server.sandbox.enabled {
        return sandbox_shim::remove_shim(&server.id);
    }

    let coverage = sandbox_shim::classify_coverage(server);
    if coverage.level == sandbox_shim::SandboxCoverageLevel::NotAvailable {
        return sandbox_shim::remove_shim(&server.id);
    }

    sandbox_shim::install_shim(server).map(|_| ())
}

fn validate_add_payload(client: Client, name: &str, command: &str) -> BackendResult<()> {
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
                .with_server_name(name.to_string()),
        );
    }

    Ok(())
}

fn validate_approval_payload(
    client: Client,
    name: &str,
    command: &str,
    args: &[String],
    approved_at: Option<&str>,
    approved_by: Option<&str>,
    approval_token: Option<&str>,
) -> BackendResult<()> {
    if approved_at.is_none() {
        return Err(BackendError::new(
            ErrorCode::Validation,
            "Approval is required before installing this server.",
        )
        .with_client(client.as_code().to_string())
        .with_server_name(name.to_string()));
    }

    if approved_by.is_none() {
        return Err(BackendError::new(
            ErrorCode::Validation,
            "Approver identity is required before installing this server.",
        )
        .with_client(client.as_code().to_string())
        .with_server_name(name.to_string()));
    }

    let token = approval_token
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            BackendError::new(
                ErrorCode::Validation,
                "Approval token is missing. Re-run permission review before installing.",
            )
            .with_client(client.as_code().to_string())
            .with_server_name(name.to_string())
        })?;
    consume_approval_token(token, client, name, command, args)?;

    Ok(())
}

fn normalize_optional_text(value: Option<String>) -> Option<String> {
    value.and_then(|entry| {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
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

fn manifest_client_codes(clients: &[ManifestClient]) -> Vec<String> {
    let raw = clients
        .iter()
        .filter_map(|client| match client {
            ManifestClient::Claude => Some("claudeDesktop".to_string()),
            ManifestClient::Cursor => Some("cursor".to_string()),
            ManifestClient::Codex => Some("codex".to_string()),
        })
        .collect::<Vec<_>>();

    sorted_unique_strings(raw)
}

fn risk_level_label(level: RiskLevel) -> &'static str {
    match level {
        RiskLevel::Low => "low",
        RiskLevel::Medium => "medium",
        RiskLevel::High => "high",
    }
}

fn analysis_confidence_label(confidence: AnalysisConfidence) -> &'static str {
    match confidence {
        AnalysisConfidence::Low => "low",
        AnalysisConfidence::Medium => "medium",
        AnalysisConfidence::High => "high",
    }
}

fn not_found_in_status(client: Client, name: &str, status: &str) -> BackendError {
    BackendError::new(
        ErrorCode::NotFound,
        format!(
            "Server '{}' was not found in {} state for {}",
            name,
            status,
            client.as_label()
        ),
    )
    .with_client(client.as_code().to_string())
    .with_server_name(name.to_string())
}

fn approval_store() -> &'static Mutex<HashMap<String, PendingApprovalEntry>> {
    PENDING_APPROVALS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn unix_timestamp_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn normalized_args(args: &[String]) -> Vec<String> {
    args.iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect()
}

fn purge_expired_approvals(store: &mut HashMap<String, PendingApprovalEntry>, now_unix: u64) {
    store.retain(|_, entry| entry.expires_at_unix > now_unix);
}

fn issue_approval_token(
    client: Client,
    name: &str,
    command: &str,
    args: &[String],
) -> BackendResult<(String, u64)> {
    let now_unix = unix_timestamp_now();
    let expires_at_unix = now_unix + APPROVAL_TOKEN_TTL_SECONDS;
    let normalized_name = name.trim().to_string();
    let normalized_command = command.trim().to_string();
    let normalized_args = normalized_args(args);

    let mut hasher = DefaultHasher::new();
    client.as_code().hash(&mut hasher);
    normalized_name.hash(&mut hasher);
    normalized_command.hash(&mut hasher);
    normalized_args.hash(&mut hasher);
    now_unix.hash(&mut hasher);
    std::process::id().hash(&mut hasher);
    let digest = hasher.finish();
    let token = format!("apr-{:x}-{:x}", now_unix, digest);

    let mut store = approval_store().lock().map_err(|_| {
        BackendError::new(
            ErrorCode::State,
            "Approval state is unavailable (lock poisoned)",
        )
    })?;
    purge_expired_approvals(&mut store, now_unix);
    store.insert(
        token.clone(),
        PendingApprovalEntry {
            client,
            name: normalized_name,
            command: normalized_command,
            args: normalized_args,
            expires_at_unix,
        },
    );

    Ok((token, expires_at_unix))
}

fn consume_approval_token(
    token: &str,
    client: Client,
    name: &str,
    command: &str,
    args: &[String],
) -> BackendResult<()> {
    let now_unix = unix_timestamp_now();
    let mut store = approval_store().lock().map_err(|_| {
        BackendError::new(
            ErrorCode::State,
            "Approval state is unavailable (lock poisoned)",
        )
    })?;
    purge_expired_approvals(&mut store, now_unix);

    let Some(entry) = store.get(token).cloned() else {
        return Err(BackendError::new(
            ErrorCode::Validation,
            "Approval token is invalid or expired. Re-run permission review before installing.",
        )
        .with_client(client.as_code().to_string())
        .with_server_name(name.to_string()));
    };

    let requested_name = name.trim().to_string();
    let requested_command = command.trim().to_string();
    let requested_args = normalized_args(args);
    if entry.client != client
        || entry.name != requested_name
        || entry.command != requested_command
        || entry.args != requested_args
    {
        return Err(BackendError::new(
            ErrorCode::Validation,
            "Approval token does not match the requested install payload. Re-run permission review.",
        )
        .with_client(client.as_code().to_string())
        .with_server_name(name.to_string()));
    }

    if entry.expires_at_unix <= now_unix {
        store.remove(token);
        return Err(BackendError::new(
            ErrorCode::Validation,
            "Approval token has expired. Re-run permission review before installing.",
        )
        .with_client(client.as_code().to_string())
        .with_server_name(name.to_string()));
    }

    store.remove(token);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_token_is_single_use() {
        let (token, _expires) = issue_approval_token(
            Client::ClaudeDesktop,
            "example",
            "node",
            &["server.js".to_string()],
        )
        .expect("token issue should succeed");

        consume_approval_token(
            &token,
            Client::ClaudeDesktop,
            "example",
            "node",
            &["server.js".to_string()],
        )
        .expect("first consume should succeed");

        let second = consume_approval_token(
            &token,
            Client::ClaudeDesktop,
            "example",
            "node",
            &["server.js".to_string()],
        );
        assert!(second.is_err(), "second consume should fail");
    }

    #[test]
    fn approval_token_rejects_payload_mismatch() {
        let (token, _expires) = issue_approval_token(
            Client::ClaudeDesktop,
            "example",
            "node",
            &["server.js".to_string()],
        )
        .expect("token issue should succeed");

        let result = consume_approval_token(
            &token,
            Client::ClaudeDesktop,
            "example",
            "python",
            &["server.py".to_string()],
        );
        assert!(result.is_err(), "mismatched payload should fail");
    }
}
