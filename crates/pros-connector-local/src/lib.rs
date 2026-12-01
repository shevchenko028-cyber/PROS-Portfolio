//! Local-machine discovery and command execution.
//!
//! Operating-system-specific probes are intentionally contained in this crate.

use pros_core::{
    AccessKind, Action, ActionResult, AttributeValue, Attributes, Capability, CapabilityId,
    Connector, ConnectorId, CoreError, IdentityId, OperationId, Resource, ResourceId, ResourceKind,
};
use std::process::Command;

const CONNECTOR_ID: &str = "local";
const RESOURCE_ID: &str = "local:machine";
const COMMAND_CAPABILITY: &str = "command.execute";
const RUN_OPERATION: &str = "run";

pub struct LocalConnector;

impl Connector for LocalConnector {
    fn id(&self) -> ConnectorId {
        ConnectorId::from(CONNECTOR_ID)
    }

    fn discover(&self) -> Result<Vec<Resource>, CoreError> {
        let facts = discover_machine()?;
        let mut attributes = Attributes::new();
        attributes.insert("machine.hostname".into(), facts.hostname.clone().into());
        attributes.insert("os.name".into(), facts.operating_system.into());
        attributes.extend(facts.os_attributes);
        attributes.insert("architecture".into(), std::env::consts::ARCH.into());
        attributes.insert("cpu.model".into(), facts.cpu_model.into());
        attributes.insert(
            "cpu.logical_count".into(),
            AttributeValue::Integer(facts.logical_cpu_count),
        );
        attributes.insert(
            "memory.total_bytes".into(),
            AttributeValue::Integer(facts.total_memory_bytes),
        );
        attributes.insert(
            "storage.device_count".into(),
            AttributeValue::Integer(facts.storage.len() as i64),
        );
        for (index, device) in facts.storage.into_iter().enumerate() {
            attributes.insert(format!("storage.{index}.name"), device.name.into());
            attributes.insert(
                format!("storage.{index}.capacity_bytes"),
                AttributeValue::Integer(device.capacity_bytes),
            );
        }
        if let Some(gpu_model) = facts.gpu_model {
            attributes.insert("gpu.model".into(), gpu_model.into());
        }

        Ok(vec![Resource {
            id: ResourceId::from(RESOURCE_ID),
            connector_id: self.id(),
            kind: ResourceKind::from("compute-node"),
            display_name: facts.hostname,
            owner_id: IdentityId::from("local-user"),
            access: AccessKind::Mine,
            attributes,
            capabilities: vec![Capability {
                id: CapabilityId::from(COMMAND_CAPABILITY),
                supported_operations: vec![OperationId::from(RUN_OPERATION)],
                attributes: Attributes::new(),
            }],
        }])
    }

    fn execute(&self, action: &Action) -> Result<ActionResult, CoreError> {
        if action.capability_id != CapabilityId::from(COMMAND_CAPABILITY) {
            return Err(CoreError::CapabilityUnavailable(
                action.capability_id.clone(),
            ));
        }
        if action.operation_id != OperationId::from(RUN_OPERATION) {
            return Err(CoreError::OperationUnavailable {
                capability_id: action.capability_id.clone(),
                operation_id: action.operation_id.clone(),
            });
        }
        if action.target != ResourceId::from(RESOURCE_ID) {
            return Err(CoreError::ResourceNotFound(action.target.clone()));
        }

        let program = string_argument(&action.arguments, "program")?;
        let arguments = ordered_arguments(&action.arguments)?;
        let output = Command::new(program)
            .args(arguments)
            .output()
            .map_err(|error| CoreError::Connector(format!("could not start command: {error}")))?;

        let exit_code = output.status.code().unwrap_or(-1) as i64;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if !output.status.success() {
            return Err(CoreError::Connector(format!(
                "command exited with code {exit_code}: {}",
                stderr.trim()
            )));
        }

        let mut attributes = Attributes::new();
        attributes.insert("exit_code".into(), AttributeValue::Integer(exit_code));
        if !stderr.is_empty() {
            attributes.insert("stderr".into(), stderr.into());
        }
        Ok(ActionResult {
            output: stdout,
            attributes,
        })
    }
}

fn string_argument<'a>(attributes: &'a Attributes, key: &str) -> Result<&'a str, CoreError> {
    match attributes.get(key) {
        Some(AttributeValue::String(value)) => Ok(value),
        Some(_) => Err(CoreError::Connector(format!(
            "{key} must be a string attribute"
        ))),
        None => Err(CoreError::Connector(format!(
            "missing required {key} attribute"
        ))),
    }
}

fn ordered_arguments(attributes: &Attributes) -> Result<Vec<&str>, CoreError> {
    let mut indexed = Vec::new();
    for (key, value) in attributes {
        let Some(index) = key.strip_prefix("argument.") else {
            continue;
        };
        let index = index
            .parse::<usize>()
            .map_err(|_| CoreError::Connector(format!("invalid command argument key: {key}")))?;
        let AttributeValue::String(value) = value else {
            return Err(CoreError::Connector(format!(
                "{key} must be a string attribute"
            )));
        };
        indexed.push((index, value.as_str()));
    }
    indexed.sort_unstable_by_key(|(index, _)| *index);
    for (expected, (actual, _)) in indexed.iter().enumerate() {
        if expected != *actual {
            return Err(CoreError::Connector(
                "command argument indexes must be contiguous from zero".into(),
            ));
        }
    }
    Ok(indexed.into_iter().map(|(_, value)| value).collect())
}

struct MachineFacts {
    hostname: String,
    operating_system: String,
    os_attributes: Attributes,
    cpu_model: String,
    logical_cpu_count: i64,
    total_memory_bytes: i64,
    storage: Vec<StorageDevice>,
    gpu_model: Option<String>,
}

struct StorageDevice {
    name: String,
    capacity_bytes: i64,
}

fn discover_machine() -> Result<MachineFacts, CoreError> {
    let platform = discover_platform()?;
    let logical_cpu_count = platform
        .logical_cpu_count
        .or_else(|| {
            std::thread::available_parallelism()
                .ok()
                .map(|count| count.get() as i64)
        })
        .ok_or_else(|| CoreError::Connector("logical CPU probe returned no value".into()))?;
    Ok(MachineFacts {
        hostname: required_fact("hostname", platform.hostname)?,
        operating_system: required_fact("operating system", platform.operating_system)?,
        os_attributes: platform.os_attributes,
        cpu_model: required_fact("CPU model", platform.cpu_model)?,
        logical_cpu_count,
        total_memory_bytes: platform
            .total_memory_bytes
            .ok_or_else(|| CoreError::Connector("total memory probe returned no value".into()))?,
        storage: platform.storage,
        gpu_model: nonempty(platform.gpu_model),
    })
}

fn required_fact(name: &str, value: Option<String>) -> Result<String, CoreError> {
    nonempty(value).ok_or_else(|| CoreError::Connector(format!("{name} probe returned no value")))
}

fn nonempty(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

struct PlatformFacts {
    hostname: Option<String>,
    operating_system: Option<String>,
    os_attributes: Attributes,
    cpu_model: Option<String>,
    logical_cpu_count: Option<i64>,
    total_memory_bytes: Option<i64>,
    storage: Vec<StorageDevice>,
    gpu_model: Option<String>,
}

#[cfg(target_os = "windows")]
fn discover_platform() -> Result<PlatformFacts, CoreError> {
    let hostname = powershell("[Environment]::MachineName");
    let windows_os = discover_windows_os();
    let operating_system = windows_os.as_ref().map(|facts| facts.display_name.clone());
    let os_attributes = windows_os
        .map(WindowsOsFacts::into_attributes)
        .unwrap_or_default();
    let cpu_model = powershell(
        "(Get-ItemProperty -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0').ProcessorNameString",
    );
    let logical_cpu_count = powershell("@(Get-ChildItem -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor' | Where-Object { $_.PSChildName -match '^\\d+$' }).Count")
        .and_then(|value| value.parse::<i64>().ok());
    let total_memory_bytes = powershell("Add-Type -AssemblyName Microsoft.VisualBasic; [int64]([Microsoft.VisualBasic.Devices.ComputerInfo]::new().TotalPhysicalMemory)")
        .and_then(|value| value.parse::<i64>().ok());
    let storage = powershell("[System.IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.DriveType -eq 'Fixed' } | ForEach-Object { \"$($_.Name)`t$($_.TotalSize)\" }")
    .map(|output| parse_storage_lines(&output))
    .unwrap_or_default();
    let gpu_model = powershell("((& pnputil.exe /enum-devices /class Display 2>$null) | ForEach-Object { if ($_ -match '^Device Description:\\s+(.+)$') { $matches[1] } } | Select-Object -Unique) -join '; '");
    Ok(PlatformFacts {
        hostname,
        operating_system,
        os_attributes,
        cpu_model,
        logical_cpu_count,
        total_memory_bytes,
        storage,
        gpu_model,
    })
}

#[cfg(target_os = "windows")]
fn powershell(script: &str) -> Option<String> {
    probe(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
    )
}

#[derive(Default)]
struct WindowsOsProbe {
    caption: Option<String>,
    version: Option<String>,
    build_number: Option<String>,
    update_build_revision: Option<String>,
    architecture: Option<String>,
    product_type: Option<String>,
    registry_product_type: Option<String>,
    installation_type: Option<String>,
    registry_product_name: Option<String>,
    edition_id: Option<String>,
    display_version: Option<String>,
}

struct WindowsOsFacts {
    display_name: String,
    caption: String,
    version: String,
    display_version: Option<String>,
    build: String,
    architecture: Option<String>,
    product_class: &'static str,
    registry_product_name: Option<String>,
}

impl WindowsOsFacts {
    fn into_attributes(self) -> Attributes {
        let mut attributes = Attributes::new();
        attributes.insert("os.family".into(), "Windows".into());
        attributes.insert("os.caption".into(), self.caption.into());
        attributes.insert("os.version".into(), self.version.into());
        attributes.insert("os.build".into(), self.build.into());
        attributes.insert("os.product_class".into(), self.product_class.into());
        if let Some(display_version) = self.display_version {
            attributes.insert("os.display_version".into(), display_version.into());
        }
        if let Some(architecture) = self.architecture {
            attributes.insert("os.architecture".into(), architecture.into());
        }
        if let Some(product_name) = self.registry_product_name {
            attributes.insert("os.registry_product_name".into(), product_name.into());
        }
        attributes
    }
}

#[cfg(target_os = "windows")]
fn discover_windows_os() -> Option<WindowsOsFacts> {
    let output = powershell(WINDOWS_OS_PROBE)?;
    normalize_windows_os(parse_windows_os_probe(&output))
}

fn parse_windows_os_probe(output: &str) -> WindowsOsProbe {
    let mut probe = WindowsOsProbe::default();
    for line in output.lines() {
        let Some((key, value)) = line.split_once('\t') else {
            continue;
        };
        let value = nonempty(Some(value.to_owned()));
        match key {
            "caption" => probe.caption = value,
            "version" => probe.version = value,
            "build_number" => probe.build_number = value,
            "update_build_revision" => probe.update_build_revision = value,
            "architecture" => probe.architecture = value,
            "product_type" => probe.product_type = value,
            "registry_product_type" => probe.registry_product_type = value,
            "installation_type" => probe.installation_type = value,
            "registry_product_name" => probe.registry_product_name = value,
            "edition_id" => probe.edition_id = value,
            "display_version" => probe.display_version = value,
            _ => {}
        }
    }
    probe
}

fn normalize_windows_os(probe: WindowsOsProbe) -> Option<WindowsOsFacts> {
    let build_number = probe.build_number.as_deref()?;
    let build_generation = build_number.split('.').next()?.parse::<u32>().ok()?;
    let product_class = windows_product_class(&probe);
    let workstation = product_class == "workstation";

    let mut caption = probe
        .caption
        .clone()
        .or_else(|| {
            probe.registry_product_name.as_ref().map(|name| {
                if name.starts_with("Microsoft ") {
                    name.clone()
                } else {
                    format!("Microsoft {name}")
                }
            })
        })
        .unwrap_or_else(|| "Microsoft Windows".into());

    if workstation && build_generation >= 22_000 {
        if caption.contains("Windows 10") {
            caption = caption.replacen("Windows 10", "Windows 11", 1);
        } else if !caption.contains("Windows 11") {
            let edition = probe
                .edition_id
                .as_deref()
                .map(windows_edition_label)
                .unwrap_or_default();
            caption = format!("Microsoft Windows 11{edition}");
        }
    }

    let build = match probe.update_build_revision.as_deref() {
        Some(revision) if !revision.is_empty() => format!("{build_number}.{revision}"),
        _ => build_number.to_owned(),
    };
    let version = probe
        .version
        .clone()
        .unwrap_or_else(|| format!("10.0.{build_number}"));
    let short_caption = caption.strip_prefix("Microsoft ").unwrap_or(&caption);
    let display_name = match probe.display_version.as_deref() {
        Some(display_version) => {
            format!("{short_caption} {display_version} (build {build})")
        }
        None => format!("{short_caption} (build {build})"),
    };

    Some(WindowsOsFacts {
        display_name,
        caption,
        version,
        display_version: probe.display_version,
        build,
        architecture: probe.architecture,
        product_class,
        registry_product_name: probe.registry_product_name,
    })
}

fn windows_product_class(probe: &WindowsOsProbe) -> &'static str {
    match probe.product_type.as_deref() {
        Some("1") => return "workstation",
        Some("2" | "3") => return "server",
        _ => {}
    }
    match probe.registry_product_type.as_deref() {
        Some(value) if value.eq_ignore_ascii_case("WinNT") => return "workstation",
        Some(value)
            if value.eq_ignore_ascii_case("ServerNT") || value.eq_ignore_ascii_case("LanmanNT") =>
        {
            return "server";
        }
        _ => {}
    }
    match probe.installation_type.as_deref() {
        Some(value) if value.eq_ignore_ascii_case("Client") => "workstation",
        Some(value) if value.contains("Server") => "server",
        _ => "unknown",
    }
}

fn windows_edition_label(edition_id: &str) -> &'static str {
    match edition_id {
        "Professional" | "ProfessionalN" | "ProfessionalWorkstation" => " Pro",
        "Core" | "CoreN" | "CoreSingleLanguage" => " Home",
        "Enterprise" | "EnterpriseN" => " Enterprise",
        "Education" | "EducationN" => " Education",
        _ => "",
    }
}

const WINDOWS_OS_PROBE: &str = r#"
$cim = $null
try {
    $cim = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop | Select-Object -First 1
} catch { }
$registry = Get-ItemProperty -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$registryProductType = (Get-ItemProperty -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\ProductOptions' -ErrorAction SilentlyContinue).ProductType
function Emit-Fact([string]$key, $value) {
    $clean = ([string]$value) -replace "[`t`r`n]", ' '
    Write-Output "$key`t$clean"
}
Emit-Fact 'caption' $cim.Caption
Emit-Fact 'version' $cim.Version
Emit-Fact 'build_number' $(if ($cim.BuildNumber) { $cim.BuildNumber } else { $registry.CurrentBuildNumber })
Emit-Fact 'update_build_revision' $registry.UBR
Emit-Fact 'architecture' $(if ($cim.OSArchitecture) { $cim.OSArchitecture } else { [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture })
Emit-Fact 'product_type' $cim.ProductType
Emit-Fact 'registry_product_type' $registryProductType
Emit-Fact 'installation_type' $registry.InstallationType
Emit-Fact 'registry_product_name' $registry.ProductName
Emit-Fact 'edition_id' $registry.EditionID
Emit-Fact 'display_version' $registry.DisplayVersion
"#;

#[cfg(target_os = "linux")]
fn discover_platform() -> Result<PlatformFacts, CoreError> {
    let hostname = read_trimmed("/etc/hostname").or_else(|| probe("hostname", &[]));
    let operating_system = read_trimmed("/etc/os-release")
        .and_then(|contents| os_release_value(&contents, "PRETTY_NAME"))
        .or_else(|| probe("uname", &["-sr"]));
    let cpu_info = read_trimmed("/proc/cpuinfo");
    let cpu_model = cpu_info.as_deref().and_then(|contents| {
        key_value_line(contents, "model name")
            .or_else(|| key_value_line(contents, "Hardware"))
            .or_else(|| key_value_line(contents, "Processor"))
            .or_else(|| key_value_line(contents, "Model"))
    });
    let total_memory_bytes = read_trimmed("/proc/meminfo")
        .as_deref()
        .and_then(|contents| key_value_line(contents, "MemTotal"))
        .and_then(|value| value.split_whitespace().next()?.parse::<i64>().ok())
        .and_then(|kibibytes| kibibytes.checked_mul(1024));
    let logical_cpu_count = cpu_info.as_deref().and_then(|contents| {
        let count = contents
            .lines()
            .filter(|line| line.starts_with("processor"))
            .count();
        (count > 0).then_some(count as i64)
    });
    let storage = probe("lsblk", &["-b", "-dn", "-o", "NAME,SIZE,TYPE"])
        .map(|output| parse_lsblk(&output))
        .unwrap_or_default();
    let gpu_model = probe(
        "sh",
        &[
            "-c",
            "lspci 2>/dev/null | grep -Ei 'VGA|3D|Display' | cut -d: -f3-",
        ],
    );
    Ok(PlatformFacts {
        hostname,
        operating_system,
        os_attributes: [("os.family".into(), "Linux".into())].into_iter().collect(),
        cpu_model,
        logical_cpu_count,
        total_memory_bytes,
        storage,
        gpu_model,
    })
}

#[cfg(target_os = "macos")]
fn discover_platform() -> Result<PlatformFacts, CoreError> {
    let hostname = probe("scutil", &["--get", "ComputerName"]).or_else(|| probe("hostname", &[]));
    let operating_system =
        probe("sw_vers", &["-productVersion"]).map(|version| format!("macOS {version}"));
    let cpu_model = probe("sysctl", &["-n", "machdep.cpu.brand_string"])
        .or_else(|| probe("sysctl", &["-n", "hw.model"]));
    let logical_cpu_count =
        probe("sysctl", &["-n", "hw.logicalcpu"]).and_then(|value| value.parse::<i64>().ok());
    let total_memory_bytes =
        probe("sysctl", &["-n", "hw.memsize"]).and_then(|value| value.parse::<i64>().ok());
    let storage = probe("df", &["-k", "/"])
        .map(|output| parse_macos_storage(&output))
        .unwrap_or_default();
    let gpu_model = probe(
        "system_profiler",
        &["SPDisplaysDataType", "-detailLevel", "mini"],
    )
    .and_then(|output| key_value_line(&output, "Chipset Model"));
    Ok(PlatformFacts {
        hostname,
        operating_system,
        os_attributes: [("os.family".into(), "macOS".into())].into_iter().collect(),
        cpu_model,
        logical_cpu_count,
        total_memory_bytes,
        storage,
        gpu_model,
    })
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
fn discover_platform() -> Result<PlatformFacts, CoreError> {
    Err(CoreError::Connector(format!(
        "local discovery is not implemented for {}",
        std::env::consts::OS
    )))
}

fn probe(program: &str, arguments: &[&str]) -> Option<String> {
    let output = Command::new(program).args(arguments).output().ok()?;
    if !output.status.success() {
        return None;
    }
    nonempty(Some(String::from_utf8_lossy(&output.stdout).into_owned()))
}

#[cfg(target_os = "linux")]
fn read_trimmed(path: &str) -> Option<String> {
    nonempty(std::fs::read_to_string(path).ok())
}

#[cfg(target_os = "linux")]
fn os_release_value(contents: &str, key: &str) -> Option<String> {
    contents.lines().find_map(|line| {
        let value = line.strip_prefix(&format!("{key}="))?;
        Some(value.trim_matches('"').to_owned())
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn key_value_line(contents: &str, key: &str) -> Option<String> {
    contents.lines().find_map(|line| {
        let (candidate, value) = line.split_once(':')?;
        (candidate.trim() == key).then(|| value.trim().to_owned())
    })
}

#[cfg(target_os = "windows")]
fn parse_storage_lines(output: &str) -> Vec<StorageDevice> {
    output
        .lines()
        .filter_map(|line| {
            let (name, capacity) = line.trim().split_once('\t')?;
            Some(StorageDevice {
                name: name.to_owned(),
                capacity_bytes: capacity.trim().parse().ok()?,
            })
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn parse_lsblk(output: &str) -> Vec<StorageDevice> {
    output
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let name = fields.next()?;
            let capacity_bytes = fields.next()?.parse().ok()?;
            let device_type = fields.next()?;
            (device_type == "disk").then(|| StorageDevice {
                name: name.to_owned(),
                capacity_bytes,
            })
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn parse_macos_storage(output: &str) -> Vec<StorageDevice> {
    output
        .lines()
        .skip(1)
        .find_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            let name = fields.first()?;
            let capacity_kibibytes = fields.get(1)?.parse::<i64>().ok()?;
            Some(vec![StorageDevice {
                name: (*name).to_owned(),
                capacity_bytes: capacity_kibibytes.checked_mul(1024)?,
            }])
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pros_core::{ConnectorManager, InMemoryResourceRegistry, NullEventBus, ResourceRegistry};
    use std::sync::Arc;

    #[test]
    fn windows_26200_pro_workstation_is_normalized_to_windows_11() {
        let facts = normalize_windows_os(WindowsOsProbe {
            caption: Some("Microsoft Windows 10 Pro".into()),
            build_number: Some("26200".into()),
            update_build_revision: Some("9168".into()),
            product_type: Some("1".into()),
            registry_product_type: Some("WinNT".into()),
            installation_type: Some("Client".into()),
            registry_product_name: Some("Windows 10 Pro".into()),
            edition_id: Some("Professional".into()),
            display_version: Some("25H2".into()),
            architecture: Some("64-bit".into()),
            ..WindowsOsProbe::default()
        })
        .unwrap();

        assert_eq!(facts.caption, "Microsoft Windows 11 Pro");
        assert_eq!(facts.display_name, "Windows 11 Pro 25H2 (build 26200.9168)");
        assert!(!facts.display_name.contains("Windows 10"));
        assert_eq!(facts.product_class, "workstation");
    }

    #[test]
    fn high_build_windows_server_is_not_reclassified_as_windows_11() {
        let facts = normalize_windows_os(WindowsOsProbe {
            caption: Some("Microsoft Windows Server 2025 Standard".into()),
            version: Some("10.0.26100".into()),
            build_number: Some("26100".into()),
            product_type: Some("3".into()),
            registry_product_type: Some("ServerNT".into()),
            installation_type: Some("Server".into()),
            display_version: Some("24H2".into()),
            ..WindowsOsProbe::default()
        })
        .unwrap();

        assert!(facts.display_name.starts_with("Windows Server 2025"));
        assert!(!facts.display_name.contains("Windows 11"));
        assert_eq!(facts.product_class, "server");
    }

    #[test]
    fn discovers_one_owned_compute_node_with_stable_facts() {
        let connector = LocalConnector;
        let resources = connector.discover().unwrap();
        assert_eq!(resources.len(), 1);
        let resource = &resources[0];
        assert_eq!(resource.id, ResourceId::from(RESOURCE_ID));
        assert_eq!(resource.connector_id, connector.id());
        assert_eq!(resource.kind, ResourceKind::from("compute-node"));
        for key in [
            "machine.hostname",
            "os.name",
            "os.family",
            "architecture",
            "cpu.model",
            "cpu.logical_count",
            "memory.total_bytes",
            "storage.device_count",
        ] {
            assert!(resource.attributes.contains_key(key), "missing {key}");
        }
        #[cfg(target_os = "windows")]
        {
            for key in [
                "os.caption",
                "os.version",
                "os.display_version",
                "os.build",
                "os.architecture",
                "os.product_class",
            ] {
                assert!(resource.attributes.contains_key(key), "missing {key}");
            }
            assert_eq!(
                resource.attributes.get("os.family"),
                Some(&AttributeValue::String("Windows".into()))
            );
        }
        assert_eq!(resource.capabilities.len(), 1);
        assert_eq!(
            resource.capabilities[0].id,
            CapabilityId::from(COMMAND_CAPABILITY)
        );
        assert_eq!(
            resource.capabilities[0].supported_operations,
            vec![OperationId::from(RUN_OPERATION)]
        );
    }

    #[test]
    fn registers_and_repeat_discovery_is_unchanged() {
        let registry = InMemoryResourceRegistry::new(Arc::new(NullEventBus));
        let mut manager = ConnectorManager::new();
        manager.add(Arc::new(LocalConnector)).unwrap();
        manager.discover_into(&registry).unwrap();
        manager.discover_into(&registry).unwrap();
        assert_eq!(registry.list().len(), 1);
    }

    #[test]
    fn runs_a_real_command_without_a_shell() {
        let connector = LocalConnector;
        let mut arguments = Attributes::new();
        #[cfg(target_os = "windows")]
        {
            arguments.insert("program".into(), "cmd.exe".into());
            arguments.insert("argument.0".into(), "/C".into());
            arguments.insert("argument.1".into(), "echo local-connector".into());
        }
        #[cfg(not(target_os = "windows"))]
        {
            arguments.insert("program".into(), "printf".into());
            arguments.insert("argument.0".into(), "local-connector".into());
        }
        let result = connector
            .execute(&Action {
                target: ResourceId::from(RESOURCE_ID),
                capability_id: CapabilityId::from(COMMAND_CAPABILITY),
                operation_id: OperationId::from(RUN_OPERATION),
                arguments,
                requested_by: IdentityId::from("test-user"),
            })
            .unwrap();
        assert!(result.output.contains("local-connector"));
        assert_eq!(
            result.attributes.get("exit_code"),
            Some(&AttributeValue::Integer(0))
        );
    }

    #[test]
    fn rejects_non_contiguous_or_non_string_arguments() {
        let mut attributes = Attributes::new();
        attributes.insert("argument.1".into(), "skipped-zero".into());
        assert!(ordered_arguments(&attributes).is_err());
        attributes.clear();
        attributes.insert("argument.0".into(), AttributeValue::Integer(1));
        assert!(ordered_arguments(&attributes).is_err());
    }
}
