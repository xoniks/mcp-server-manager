# MCP Server Manager

### What This Is
MCP Server Manager is a local desktop app for people who run MCP servers in AI clients like Claude Desktop and Cursor. It gives you one place to see what is installed, run health checks, review security signals, and apply lifecycle actions. The goal is to replace manual config editing with a single control plane backed by a manifest.

### Current Status

| Area                      | Status        | Notes                                                                 |
|---------------------------|---------------|-----------------------------------------------------------------------|
| Server Inventory          | ✅ Complete   | Manifest-backed inventory and lifecycle controls are working.         |
| Health Diagnostics        | ✅ Complete   | Runtime/command/handshake checks with classified failures.            |
| Manifest Store            | 🟡 Partial    | Schema/read-write are solid; migration and bootstrap analysis gaps remain. |
| Capability Analysis       | 🟡 Partial    | Static analyzer works, but bootstrap-imported externals are not auto-analyzed. |
| Risk Scoring              | 🟡 Partial    | Rules are implemented; imported externals can stay default-low until rescan. |
| Permission Approval       | ✅ Complete   | Add flow is approval-gated in UI and backend.                         |
| Sandbox Mode              | 🟡 Partial    | Shim controls are active but soft; missing-shim fallback can bypass enforcement. |
| Policy Engine             | 🟡 Partial    | Warning-only evaluation works; violations are not persisted.          |
| Cross-client Sync         | 🟡 Partial    | Claude + Cursor + Codex stdio sync work; Codex remote URL entries are not managed yet. |
| Enterprise Registry       | ❌ Not built  | Not started (Phase 4 scope).                                          |

### Architecture
The app keeps an internal manifest at `~/.mcp-manager/manifest.json` and treats it as the canonical record for server state; client config files are derived outputs, with bootstrap/reset as the only import paths. Inventory & Doctor provides server listing and health checks from manifest-backed records. Lifecycle Engine handles add/disable/enable/remove/convert actions and persists those changes. Security & Trust runs static capability analysis, risk scoring, policy warnings, and sandbox metadata. Cross-Client Output Engine regenerates supported client config files from manifest state. The stack is Tauri with a Rust backend and a React (Vite) frontend.

### Getting Started
- Prerequisites: Node.js + npm, Rust toolchain, and Tauri system dependencies for your OS.
  - Linux (Debian/Ubuntu): `sudo apt-get install -y pkg-config libglib2.0-dev libgtk-3-dev libwebkit2gtk-4.1-dev`
- Install: `npm ci` (preferred for reproducible lockfile installs)
- Run: `npm run tauri dev`

### How It Works
When you open the app, it loads server inventory from the internal manifest and shows enabled/disabled state, ownership (managed vs external), and quick actions for each row. You can disable, enable, remove, rescan, and inspect server details without editing client JSON directly.

Health Check runs runtime detection, command resolution, and MCP initialize handshake tests, then shows structured diagnostics with a failure type, explanation, suggestion, and raw stderr details when a check fails.

Adding a server always starts with a permission review modal that shows inferred capabilities, risk level, and reasons before install is committed. The install writes to manifest and then syncs client configs. Backend approval is validated with a short-lived, single-use token issued by preview and bound to the exact install payload.

The security dashboard summarizes total servers, high-risk servers, network-enabled servers, full-filesystem servers, and policy violations, and each card can filter the table. Note: counts are only as accurate as the latest capability/risk analysis data.

Server Details includes an Environment tab with configured env keys, detected sensitive-key hints, runtime pass-through keys, sandbox controls, and per-key sandbox whitelist toggles. Note: there is no UI yet to create/edit env keys for managed servers.

External servers are flagged as unverified and can be converted to managed from the details view. Conversion now performs a managed reinstall for Node package-based MCP servers (`@modelcontextprotocol/server-*`), rewrites manifest runtime fields, and syncs client configs; non-package external command styles still require manual migration.

Sandbox mode generates a wrapper shim for managed servers and can enforce env-key filtering, optional working-directory restriction, and proxy-based network blocking. Note: this is soft enforcement, and if a shim is missing the app currently falls back to the original command path.

Policy checks run rule-based warning evaluation and surface violations in both summary and detail views. Note: violations are computed at read time and are not persisted in manifest.

### Supported Clients

| Client         | Config Format | Config Path                                                                 | Status        |
|----------------|---------------|------------------------------------------------------------------------------|---------------|
| Claude Desktop | JSON          | macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`; Windows: `%APPDATA%/Claude/claude_desktop_config.json`; Linux: `${XDG_CONFIG_HOME:-~/.config}/Claude/claude_desktop_config.json` | Supported     |
| Cursor         | JSON          | macOS: `~/.cursor/mcp.json`; Windows: `~/.cursor/mcp.json` or `%APPDATA%/Cursor/mcp.json`; Linux: `~/.cursor/mcp.json` and `${XDG_CONFIG_HOME:-~/.config}/Cursor/mcp.json` | Supported     |
| OpenAI Codex   | TOML          | `~/.codex/config.toml`                                                       | Supported (stdio servers) |

### Security Model
- Capability analysis is static: it infers permissions from command, args, env key names, known package defaults, and path/network hints; it does not prove runtime behavior.
- Risk score is rule-based (`low`/`medium`/`high`) and explainable through reasons like process execution, network+filesystem combinations, detected secrets, and external sinks.
- Sandbox mode enforces only what the shim can control at process launch time (env filtering, cwd, proxy vars). It cannot guarantee hard network/process isolation, and proxy bypass is possible.
- Policy engine currently provides warning-only violations and recommendations. It is useful for visibility, but there is no blocking/enforcement mode in the current build.

### Roadmap
Phase 1 delivered the local control plane baseline: inventory, lifecycle actions, and health checks for existing supported clients.

Phase 2 is substantially delivered and running: manifest-first architecture, approval-gated add flow, static analyzer, risk scoring, dashboard, environment inspector, sandbox controls, and policy warnings are in place. Managed conversion now includes Node package reinstall, while Codex remote URL management and bootstrap external analysis remain unfinished.

Phase 3 is planned to focus on stronger runtime enforcement: hard sandbox primitives, stricter managed ownership guarantees, better cross-client parity, and higher-assurance trust controls.

Phase 4 remains on the horizon for enterprise capabilities such as shared registry workflows, team sync, and policy pack distribution/governance.

### Known Limitations
- Bootstrap-imported external servers are not automatically analyzed/risk-scored until rescan or conversion.
- External-to-managed conversion reinstall currently supports Node package-based MCP servers (`@modelcontextprotocol/server-*`) only; other command styles are not auto-migrated yet.
- Codex remote URL server entries are discovered but intentionally skipped by manager import/sync flows (stdio-only management today).
- Approval tokens validate preview-to-install integrity but do not provide identity-backed authorization.
- Sandbox enforcement is soft and can be bypassed; missing shim currently falls back to original command.
- Policy violations are not persisted in manifest.
