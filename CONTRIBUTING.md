# Contributing to MCP Server Manager

Thanks for contributing. This guide keeps contributions predictable and easy to review.

## Development Setup

1. Install Node.js + npm.
2. Install Rust (1.77.2 or newer).
3. Install Tauri OS dependencies listed in the README.
4. Install project dependencies:

```bash
npm ci
```

## Local Validation

Run these before opening a PR:

```bash
npm run lint
npm run build
cargo test --manifest-path src-tauri/Cargo.toml
```

For local app development:

```bash
npm run tauri dev
```

## Pull Request Rules

- Keep PRs focused on one change set.
- Include a clear description of user impact and risks.
- Update docs when behavior changes.
- Add or update tests when logic changes.
- Link related issues in the PR description.

## Commit Guidance

- Use short, imperative commit messages.
- Prefer small commits that are easy to review.
- Avoid mixing refactors with behavior changes in one commit unless necessary.

## Issue Reporting

- Use GitHub issue templates.
- Include reproduction steps, expected behavior, and actual behavior.
- Add OS + app version details for runtime issues.
