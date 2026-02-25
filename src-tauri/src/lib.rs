mod backend_error;
mod doctor_health_checks;
mod health_failure_classifier;
mod managed_installer;
mod manifest_store;
mod mcp_config_reader;
mod output_engine;
mod policy_engine;
mod risk_scorer;
mod sandbox_shim;
mod server_toggle;
mod static_analyzer;

#[tauri::command]
fn list_mcp_servers() -> mcp_config_reader::InventoryResponse {
    manifest_store::read_inventory()
}

#[tauri::command]
fn check_mcp_servers_health(
) -> backend_error::BackendResult<Vec<doctor_health_checks::ServerHealth>> {
    doctor_health_checks::run_doctor_health_checks()
}

#[tauri::command]
fn disable_mcp_server(
    client: mcp_config_reader::Client,
    name: String,
) -> backend_error::BackendResult<String> {
    server_toggle::disable_server(client, name)
}

#[tauri::command]
fn enable_mcp_server(
    client: mcp_config_reader::Client,
    name: String,
) -> backend_error::BackendResult<String> {
    server_toggle::enable_server(client, name)
}

#[tauri::command]
fn remove_mcp_server(
    client: mcp_config_reader::Client,
    name: String,
    confirmed: bool,
) -> backend_error::BackendResult<String> {
    server_toggle::remove_server(client, name, confirmed)
}

#[tauri::command]
fn add_mcp_server(
    client: mcp_config_reader::Client,
    name: String,
    command: String,
    args: Vec<String>,
    approved_at: Option<String>,
    approved_by: Option<String>,
    approval_token: Option<String>,
) -> backend_error::BackendResult<String> {
    server_toggle::add_server(
        client,
        name,
        command,
        args,
        approved_at,
        approved_by,
        approval_token,
    )
}

#[tauri::command]
fn preview_add_mcp_server(
    client: mcp_config_reader::Client,
    name: String,
    command: String,
    args: Vec<String>,
) -> backend_error::BackendResult<server_toggle::PendingServerAssessment> {
    server_toggle::preview_server_add(client, name, command, args)
}

#[tauri::command]
fn rescan_mcp_server(
    client: mcp_config_reader::Client,
    name: String,
) -> backend_error::BackendResult<String> {
    server_toggle::rescan_server(client, name)
}

#[tauri::command]
fn get_mcp_server_env_details(
    client: mcp_config_reader::Client,
    name: String,
) -> backend_error::BackendResult<server_toggle::ServerEnvironmentDetails> {
    server_toggle::read_server_environment(client, name)
}

#[tauri::command]
fn set_mcp_server_env_whitelist(
    client: mcp_config_reader::Client,
    name: String,
    key: String,
    allowed: bool,
) -> backend_error::BackendResult<String> {
    server_toggle::set_server_env_whitelist(client, name, key, allowed)
}

#[tauri::command]
fn convert_mcp_server_to_managed(
    client: mcp_config_reader::Client,
    name: String,
) -> backend_error::BackendResult<server_toggle::ManagedConversionResult> {
    server_toggle::convert_server_to_managed(client, name)
}

#[tauri::command]
fn reset_mcp_manifest() -> backend_error::BackendResult<String> {
    server_toggle::reset_manifest()
}

#[tauri::command]
fn set_mcp_server_sandbox_config(
    client: mcp_config_reader::Client,
    name: String,
    enabled: bool,
    restrict_working_dir: Option<String>,
    block_network: bool,
) -> backend_error::BackendResult<String> {
    server_toggle::set_server_sandbox_config(
        client,
        name,
        enabled,
        restrict_working_dir,
        block_network,
    )
}

#[tauri::command]
fn regenerate_mcp_server_sandbox_shim(
    client: mcp_config_reader::Client,
    name: String,
) -> backend_error::BackendResult<String> {
    server_toggle::regenerate_server_sandbox_shim(client, name)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            if cfg!(debug_assertions) {
                app.handle().plugin(
                    tauri_plugin_log::Builder::default()
                        .level(log::LevelFilter::Info)
                        .build(),
                )?;
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            list_mcp_servers,
            check_mcp_servers_health,
            disable_mcp_server,
            enable_mcp_server,
            remove_mcp_server,
            preview_add_mcp_server,
            add_mcp_server,
            rescan_mcp_server,
            get_mcp_server_env_details,
            set_mcp_server_env_whitelist,
            convert_mcp_server_to_managed,
            reset_mcp_manifest,
            set_mcp_server_sandbox_config,
            regenerate_mcp_server_sandbox_shim
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
