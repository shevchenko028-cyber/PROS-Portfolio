use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn binary_name(base: &str, target: &str) -> String {
    if target.contains("windows") {
        format!("{base}.exe")
    } else {
        base.to_owned()
    }
}

fn copy_if_changed(source: &Path, destination: &Path) -> Result<(), String> {
    let source_bytes = fs::read(source)
        .map_err(|error| format!("failed to read {}: {error}", source.display()))?;
    let unchanged =
        fs::read(destination).is_ok_and(|destination_bytes| destination_bytes == source_bytes);
    if !unchanged {
        fs::write(destination, source_bytes)
            .map_err(|error| format!("failed to write {}: {error}", destination.display()))?;
        let permissions = fs::metadata(source)
            .map_err(|error| format!("failed to read {} metadata: {error}", source.display()))?
            .permissions();
        fs::set_permissions(destination, permissions).map_err(|error| {
            format!(
                "failed to set {} permissions: {error}",
                destination.display()
            )
        })?;
    }
    Ok(())
}

fn prepare_agent_sidecar() -> Result<(), String> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").map_err(|e| e.to_string())?);
    let workspace_root = manifest_dir
        .ancestors()
        .nth(3)
        .ok_or_else(|| "could not locate workspace root".to_owned())?;
    let target = env::var("TARGET").map_err(|e| e.to_string())?;
    let profile = env::var("PROFILE").map_err(|e| e.to_string())?;
    let sidecar_target = workspace_root.join("target").join("pros-sidecar-build");
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());

    let mut command = Command::new(cargo);
    command
        .arg("build")
        .arg("--manifest-path")
        .arg(workspace_root.join("Cargo.toml"))
        .arg("--package")
        .arg("pros-agent")
        .arg("--target")
        .arg(&target)
        .arg("--target-dir")
        .arg(&sidecar_target)
        .env_remove("CARGO_MAKEFLAGS");
    if profile == "release" {
        command.arg("--release");
    }
    let status = command
        .status()
        .map_err(|error| format!("failed to invoke Cargo for pros-agent: {error}"))?;
    if !status.success() {
        return Err(format!("pros-agent build failed with status {status}"));
    }

    let source = sidecar_target
        .join(&target)
        .join(&profile)
        .join(binary_name("pros-agent", &target));
    let binaries = manifest_dir.join("binaries");
    fs::create_dir_all(&binaries)
        .map_err(|error| format!("failed to create {}: {error}", binaries.display()))?;
    let destination = binaries.join(binary_name(&format!("pros-agent-{target}"), &target));
    copy_if_changed(&source, &destination)
}

fn main() {
    println!("cargo:rerun-if-changed=../../../apps/pros-agent/src");
    println!("cargo:rerun-if-changed=../../../apps/pros-agent/Cargo.toml");
    println!("cargo:rerun-if-changed=../../../crates/pros-protocol/src");
    println!("cargo:rerun-if-changed=../../../crates/pros-protocol/Cargo.toml");
    prepare_agent_sidecar().expect("failed to prepare pros-agent sidecar");
    tauri_build::build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidecar_binary_name_is_target_aware() {
        assert_eq!(
            binary_name(
                "pros-agent-x86_64-pc-windows-msvc",
                "x86_64-pc-windows-msvc"
            ),
            "pros-agent-x86_64-pc-windows-msvc.exe"
        );
        assert_eq!(
            binary_name("pros-agent-aarch64-apple-darwin", "aarch64-apple-darwin"),
            "pros-agent-aarch64-apple-darwin"
        );
    }
}
