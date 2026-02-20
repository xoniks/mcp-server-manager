mod backend_error;
mod doctor_health_checks;
mod mcp_config_reader;
mod server_toggle;

#[tauri::command]
fn list_mcp_servers() -> mcp_config_reader::InventoryResponse {
  mcp_config_reader::read_inventory()
}

#[tauri::command]
fn check_mcp_servers_health() -> backend_error::BackendResult<Vec<doctor_health_checks::ServerHealth>> {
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
) -> backend_error::BackendResult<String> {
  server_toggle::add_server(client, name, command, args)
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
      add_mcp_server
    ])
    .run(tauri::generate_context!())
    .expect("error while running tauri application");
}
