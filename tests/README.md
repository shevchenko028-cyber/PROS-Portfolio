# Test organization and validation

Automated Rust tests are colocated with their components. Run the full workspace suite from the repository root:

```sh
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

The suite covers resource registry and authorization contracts, local and SSH connector behavior, protocol serialization, agent lifecycle and routing, persistent node identity, enrollment validation, and pairing state transitions.

The recorded Windows portfolio validation produced 110 passing tests, zero failures and one ignored live SSH integration test. That test requires a separately configured authorized SSH host.

Frontend validation from `apps/pros-desktop` uses `pnpm install --frozen-lockfile`, `pnpm typecheck` and `pnpm build`. A manual native desktop smoke test verified local resource discovery and `hostname.exe` execution with exit code 0. These are recorded local results, not continuous integration or independent security certification.
