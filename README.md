# Personal Resource OS (PROS)

**A provider-agnostic resource management prototype built with Rust, Tauri, React, and TypeScript.**

PROS explores a unified approach to discovering, representing, and operating heterogeneous computing resources across local and remote environments.

![Resource Explorer](apps/pros-desktop/my-resources.png)

## Engineering Objectives

- Provider-neutral resource abstraction.
- Separation of domain logic, transport, and presentation.
- Capability-based action execution.
- Persistent cryptographic node identity.
- Explicit enrollment and human-authorized pairing.
- Modular, extensible system architecture.

## Architecture

The Rust workspace consists of nine components:

| Component | Responsibility |
|---|---|
| pros-core | Resource registry, authorization, and action routing |
| pros-identity | Persistent node identity and Ed25519 keys |
| pros-enrollment | Signed enrollment and trust management |
| pros-pairing | Temporary, human-authorized pairing state machine |
| pros-protocol | Versioned JSON Lines IPC |
| pros-agent | Local resource discovery and execution |
| pros-connector-local | Local machine integration |
| pros-connector-ssh | Remote Linux integration |
| pros-desktop | Tauri, React, and TypeScript interface |

See [ARCHITECTURE.md](ARCHITECTURE.md) for component boundaries, architectural invariants, and implementation limitations.

## Validation

- 110 automated Rust tests passed.
- Zero failed tests; one live SSH test skipped.
- Rust formatting and strict Clippy checks passed.
- TypeScript type checking and production frontend build passed.
- Native desktop startup and hardware discovery verified.
- End-to-end local command execution verified with exit code 0.

## Resource Explorer

![Resource details](apps/pros-desktop/selected-resource.png)

Screenshots illustrate an earlier local and remote resource demonstration. Public preview data has been sanitized.

## Development Environment

Validated on Windows 11 with:

- Rust and Cargo 1.97.1
- Node.js 24.12.0
- pnpm 11.21.0
- Tauri 2
- React 19
- TypeScript 5
- Vite 7

## Running the Project

Install the Rust, Node.js, pnpm, and Tauri platform prerequisites.

From the repository root:

    cargo test --workspace
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings

From apps/pros-desktop:

    pnpm install --frozen-lockfile
    pnpm typecheck
    pnpm build
    pnpm tauri dev

On Windows PowerShell, pnpm.cmd may be used instead of pnpm.

Remote SSH resources require separate configuration.

## Current Limitations

PROS is an experimental engineering prototype, not a production-ready distributed operating system.

Remote agent networking, distributed scheduling, compute sharing, mesh networking, and marketplace functionality are not implemented. The project has not undergone an independent security audit.

## Development Approach

Developed through AI-assisted engineering, iterative prototyping, explicit architectural constraints, milestone-based version control, and automated validation.

This repository is a sanitized portfolio snapshot of the original development project.