# MCP Server Manager

Current version: `0.1.0`

MCP Server Manager is a local desktop control plane for MCP servers used by AI clients. It replaces manual client config edits with a manifest-driven workflow for inventory, health diagnostics, lifecycle operations, and security analysis.

## Screenshot / Demo

![MCP Server Manager icon](./src-tauri/icons/icon.png)

## Feature Overview

- Manifest-first server inventory and lifecycle actions (add, enable, disable, remove, convert).
- Health diagnostics for runtime, command resolution, and MCP handshake behavior.
- Security and trust insights: static capability analysis, risk scoring, and policy warnings.
- Sandbox shim controls for env filtering, optional working directory restriction, and proxy-based network blocking.
- Cross-client config sync from a canonical internal manifest.

## Supported Platforms

- macOS
- Windows
- Linux

## Supported AI Clients

- Claude Desktop
- Cursor
- OpenAI Codex (stdio servers)

## Installation

### Prerequisites

- Node.js and npm (`npm ci` is used for reproducible installs).
- Rust toolchain (`rustup`, `cargo`) with Rust `1.77.2` or newer.
- Tauri system dependencies for your OS:
  - macOS: Xcode Command Line Tools.
  - Windows: Microsoft C++ Build Tools and WebView2 runtime.
  - Linux (Debian/Ubuntu):
    - `sudo apt-get install -y pkg-config libglib2.0-dev libgtk-3-dev libwebkit2gtk-4.1-dev`
    - Release bundling also uses `libayatana-appindicator3-dev librsvg2-dev patchelf`.

### Install Dependencies

```bash
npm ci
```

## Getting Started

Run the desktop app in development mode:

```bash
npm run tauri dev
```

## Build From Source

Build frontend assets:

```bash
npm run build
```

Build native desktop bundles:

```bash
npm run tauri build
```

## Architecture

- Canonical state is stored in `~/.mcp-manager/manifest.json`.
- Client config files are generated outputs derived from manifest state.
- Bootstrap/reset import paths are supported for reconciliation.
- Stack:
  - Backend: Rust + Tauri
  - Frontend: React + Vite

## Known Limitations

- Bootstrap-imported external servers are analyzed automatically, but confidence remains lower for unknown or external command styles.
- External-to-managed conversion reinstall currently supports Node package-based MCP servers (`@modelcontextprotocol/server-*`) only.
- Codex remote URL server entries are discovered but intentionally skipped by manager import/sync flows (stdio-only management today).
- Approval tokens validate preview-to-install integrity but do not provide identity-backed authorization.
- Sandbox enforcement is soft and can be bypassed; if a sandbox shim is missing or invalid, diagnostics fail and sandboxed sync skips that server until shim integrity is restored.
- Policy violations are computed at read time and are not persisted in manifest.

## License

MIT. See [LICENSE](./LICENSE).
