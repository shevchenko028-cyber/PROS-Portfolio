//! Remote Linux discovery and command execution over OpenSSH.
//!
//! SSH configuration, process invocation, remote shell quoting, and Linux probe
//! parsing are contained in this crate and are not exposed to Core.

use pros_core::{
    AccessKind, Action, ActionResult, AttributeValue, Attributes, Capability, CapabilityId,
    Connector, ConnectorId, CoreError, IdentityId, OperationId, Resource, ResourceId, ResourceKind,
};
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

const COMMAND_CAPABILITY: &str = "command.execute";
const RUN_OPERATION: &str = "run";

#[derive(Clone, Debug)]
pub struct SshConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub identity_file: Option<PathBuf>,
    pub known_hosts_file: Option<PathBuf>,
    pub connect_timeout: Duration,
    pub owner_id: IdentityId,
    pub access: AccessKind,
}

impl SshConfig {
    pub fn new(host: impl Into<String>, username: impl Into<String>, owner_id: IdentityId) -> Self {
        Self {
            host: host.into(),
            port: 22,
            username: username.into(),
            identity_file: None,
            known_hosts_file: None,
            connect_timeout: Duration::from_secs(10),
            owner_id,
            access: AccessKind::Mine,
        }
    }
}

pub struct SshConnector {
    config: SshConfig,
    transport: Arc<dyn Transport>,
}

impl SshConnector {
    pub fn new(config: SshConfig) -> Result<Self, CoreError> {
        validate_config(&config)?;
        let transport = Arc::new(OpenSshTransport {
            config: config.clone(),
        });
        Ok(Self { config, transport })
    }

    fn resource_id(&self) -> ResourceId {
        ResourceId(format!("{}:machine", self.id().0))
    }
}

impl Connector for SshConnector {
    fn id(&self) -> ConnectorId {
        ConnectorId(format!(
            "ssh:{}@{}:{}",
            self.config.username, self.config.host, self.config.port
        ))
    }

    fn discover(&self) -> Result<Vec<Resource>, CoreError> {
        let remote_command = shell_command("sh", &["-c", DISCOVERY_SCRIPT]);
        let output = self.transport.run(&remote_command)?;
        ensure_success("remote discovery", &output)?;
        let facts = parse_discovery(&output.stdout)?;

        let mut attributes = Attributes::new();
        attributes.insert("machine.hostname".into(), facts.hostname.clone().into());
        attributes.insert("os.name".into(), facts.operating_system.into());
        attributes.insert("os.family".into(), "linux".into());
        attributes.insert("architecture".into(), facts.architecture.into());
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
            id: self.resource_id(),
            connector_id: self.id(),
            kind: ResourceKind::from("compute-node"),
            display_name: facts.hostname,
            owner_id: self.config.owner_id.clone(),
            access: self.config.access.clone(),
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
        if action.target != self.resource_id() {
            return Err(CoreError::ResourceNotFound(action.target.clone()));
        }

        let program = string_argument(&action.arguments, "program")?;
        let arguments = ordered_arguments(&action.arguments)?;
        let remote_command = shell_command(program, &arguments);
        let output = self.transport.run(&remote_command)?;
        ensure_success("remote command", &output)?;

        let mut attributes = Attributes::new();
        attributes.insert(
            "exit_code".into(),
            AttributeValue::Integer(output.exit_code),
        );
        if !output.stderr.is_empty() {
            attributes.insert("stderr".into(), output.stderr.into());
        }
        Ok(ActionResult {
            output: output.stdout,
            attributes,
        })
    }
}

fn validate_config(config: &SshConfig) -> Result<(), CoreError> {
    if !valid_endpoint_part(&config.host) {
        return Err(CoreError::Connector("invalid SSH host".into()));
    }
    if config.username.is_empty()
        || config.username.starts_with('-')
        || config.username.chars().any(|character| {
            character.is_whitespace() || character.is_control() || character == '@'
        })
    {
        return Err(CoreError::Connector("invalid SSH username".into()));
    }
    if config.port == 0 {
        return Err(CoreError::Connector("SSH port must be nonzero".into()));
    }
    if config.connect_timeout.is_zero() || config.connect_timeout > Duration::from_secs(3600) {
        return Err(CoreError::Connector(
            "SSH connect timeout must be between 1 and 3600 seconds".into(),
        ));
    }
    Ok(())
}

fn valid_endpoint_part(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && !value.chars().any(|character| {
            character.is_whitespace() || character.is_control() || character == '@'
        })
}

trait Transport: Send + Sync {
    fn run(&self, remote_command: &str) -> Result<TransportOutput, CoreError>;
}

struct OpenSshTransport {
    config: SshConfig,
}

impl OpenSshTransport {
    fn command(&self, remote_command: &str) -> Command {
        let timeout = self.config.connect_timeout.as_secs().to_string();
        let port = self.config.port.to_string();
        let target = format!("{}@{}", self.config.username, self.config.host);
        let mut command = Command::new("ssh");
        command
            .arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg("NumberOfPasswordPrompts=0")
            .arg("-o")
            .arg("StrictHostKeyChecking=yes")
            .arg("-o")
            .arg(format!("ConnectTimeout={timeout}"))
            .arg("-p")
            .arg(port);
        if let Some(known_hosts_file) = &self.config.known_hosts_file {
            let mut option = OsString::from("UserKnownHostsFile=");
            option.push(known_hosts_file);
            command.arg("-o").arg(option);
        }
        if let Some(identity_file) = &self.config.identity_file {
            command
                .arg("-o")
                .arg("IdentitiesOnly=yes")
                .arg("-i")
                .arg(identity_file);
        }
        command.arg(target).arg(remote_command);
        command
    }
}

impl Transport for OpenSshTransport {
    fn run(&self, remote_command: &str) -> Result<TransportOutput, CoreError> {
        let output = self
            .command(remote_command)
            .output()
            .map_err(|error| CoreError::Connector(format!("could not start SSH: {error}")))?;
        Ok(TransportOutput {
            exit_code: output.status.code().unwrap_or(-1) as i64,
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

#[derive(Clone, Debug)]
struct TransportOutput {
    exit_code: i64,
    stdout: String,
    stderr: String,
}

fn ensure_success(context: &str, output: &TransportOutput) -> Result<(), CoreError> {
    if output.exit_code == 0 {
        return Ok(());
    }
    Err(CoreError::Connector(format!(
        "{context} failed with exit code {}: {}",
        output.exit_code,
        output.stderr.trim()
    )))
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

fn shell_command(program: &str, arguments: &[&str]) -> String {
    std::iter::once(program)
        .chain(arguments.iter().copied())
        .map(shell_quote)
        .collect::<Vec<_>>()
        .join(" ")
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

struct MachineFacts {
    hostname: String,
    operating_system: String,
    architecture: String,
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

fn parse_discovery(output: &str) -> Result<MachineFacts, CoreError> {
    let mut hostname = None;
    let mut operating_system = None;
    let mut architecture = None;
    let mut cpu_model = None;
    let mut logical_cpu_count = None;
    let mut total_memory_bytes = None;
    let mut storage = Vec::new();
    let mut gpu_model = None;

    for line in output.lines() {
        let fields = line.split('\t').collect::<Vec<_>>();
        match fields.as_slice() {
            ["hostname", value] => hostname = nonempty(value),
            ["os", value] => operating_system = nonempty(value),
            ["architecture", value] => architecture = nonempty(value),
            ["cpu_model", value] => cpu_model = nonempty(value),
            ["logical_cpu_count", value] => logical_cpu_count = parse_positive(value),
            ["total_memory_bytes", value] => total_memory_bytes = parse_positive(value),
            ["storage", name, capacity] => {
                if let (Some(name), Some(capacity_bytes)) =
                    (nonempty(name), parse_positive(capacity))
                {
                    storage.push(StorageDevice {
                        name,
                        capacity_bytes,
                    });
                }
            }
            ["gpu_model", value] => gpu_model = nonempty(value),
            _ => {}
        }
    }

    Ok(MachineFacts {
        hostname: required("hostname", hostname)?,
        operating_system: required("operating system", operating_system)?,
        architecture: required("architecture", architecture)?,
        cpu_model: required("CPU model", cpu_model)?,
        logical_cpu_count: logical_cpu_count.ok_or_else(|| {
            CoreError::Connector("remote logical CPU probe returned no value".into())
        })?,
        total_memory_bytes: total_memory_bytes.ok_or_else(|| {
            CoreError::Connector("remote total memory probe returned no value".into())
        })?,
        storage,
        gpu_model,
    })
}

fn nonempty(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

fn parse_positive(value: &str) -> Option<i64> {
    value.trim().parse().ok().filter(|value| *value > 0)
}

fn required(name: &str, value: Option<String>) -> Result<String, CoreError> {
    value.ok_or_else(|| CoreError::Connector(format!("remote {name} probe returned no value")))
}

const DISCOVERY_SCRIPT: &str = r#"
set -eu
emit() {
    key=$1
    value=$(printf '%s' "$2" | tr '\t\r\n' '   ')
    printf '%s\t%s\n' "$key" "$value"
}

hostname_value=$(hostname 2>/dev/null || true)
architecture_value=$(uname -m 2>/dev/null || true)
if [ -r /etc/os-release ]; then
    . /etc/os-release
    os_value=${PRETTY_NAME:-${NAME:-Linux}}
else
    os_value=$(uname -sr 2>/dev/null || true)
fi
cpu_model=$(awk -F: '/^(model name|Hardware|Processor|Model)[[:space:]]*:/{gsub(/^[ \t]+|[ \t]+$/, "", $2); print $2; exit}' /proc/cpuinfo 2>/dev/null || true)
if [ -z "$cpu_model" ]; then cpu_model=$architecture_value; fi
logical_cpu_count=$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null || true)
total_memory_bytes=$(awk '/^MemTotal:/{printf "%.0f", $2 * 1024; exit}' /proc/meminfo 2>/dev/null || true)

emit hostname "$hostname_value"
emit os "$os_value"
emit architecture "$architecture_value"
emit cpu_model "$cpu_model"
emit logical_cpu_count "$logical_cpu_count"
emit total_memory_bytes "$total_memory_bytes"

if command -v lsblk >/dev/null 2>&1; then
    lsblk -b -dn -o NAME,SIZE,TYPE 2>/dev/null | awk '$3 == "disk" {printf "storage\t/dev/%s\t%s\n", $1, $2}'
else
    df -Pk / 2>/dev/null | awk 'NR == 2 {printf "storage\t%s\t%.0f\n", $1, $2 * 1024}'
fi

if command -v lspci >/dev/null 2>&1; then
    gpu_model=$(lspci 2>/dev/null | grep -Ei 'VGA|3D|Display' | sed -E 's/^.*(VGA compatible controller|3D controller|Display controller):[[:space:]]*//' | paste -sd ';' - || true)
    if [ -n "$gpu_model" ]; then emit gpu_model "$gpu_model"; fi
fi
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use pros_connector_local::LocalConnector;
    use pros_core::{ConnectorManager, InMemoryResourceRegistry, NullEventBus, ResourceRegistry};
    use std::collections::VecDeque;
    use std::sync::Mutex;

    const DISCOVERY_OUTPUT: &str = "\
hostname\tlinux-node\n\
os\tExample Linux 1.0\n\
architecture\tx86_64\n\
cpu_model\tExample CPU\n\
logical_cpu_count\t8\n\
total_memory_bytes\t17179869184\n\
storage\t/dev/sda\t1000000000000\n\
gpu_model\tExample GPU\n";

    struct FakeTransport {
        outputs: Mutex<VecDeque<TransportOutput>>,
        commands: Mutex<Vec<String>>,
    }

    impl FakeTransport {
        fn new(outputs: Vec<TransportOutput>) -> Self {
            Self {
                outputs: Mutex::new(outputs.into()),
                commands: Mutex::new(Vec::new()),
            }
        }
    }

    impl Transport for FakeTransport {
        fn run(&self, remote_command: &str) -> Result<TransportOutput, CoreError> {
            self.commands.lock().unwrap().push(remote_command.into());
            self.outputs
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| CoreError::Connector("fake transport exhausted".into()))
        }
    }

    fn success(stdout: &str) -> TransportOutput {
        TransportOutput {
            exit_code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    fn test_connector(outputs: Vec<TransportOutput>) -> SshConnector {
        let config = SshConfig::new("linux.example", "remote-user", IdentityId::from("owner"));
        SshConnector {
            config,
            transport: Arc::new(FakeTransport::new(outputs)),
        }
    }

    #[test]
    fn parses_remote_linux_into_generic_resource_schema() {
        let connector = test_connector(vec![success(DISCOVERY_OUTPUT)]);
        let resource = connector.discover().unwrap().pop().unwrap();
        assert_eq!(resource.connector_id, connector.id());
        assert_eq!(resource.kind, ResourceKind::from("compute-node"));
        assert_eq!(
            resource.attributes.get("machine.hostname"),
            Some(&AttributeValue::String("linux-node".into()))
        );
        assert_eq!(
            resource.attributes.get("memory.total_bytes"),
            Some(&AttributeValue::Integer(17_179_869_184))
        );
        assert_eq!(resource.capabilities.len(), 1);
        assert_eq!(
            resource.capabilities[0].supported_operations,
            vec![OperationId::from(RUN_OPERATION)]
        );
    }

    #[test]
    fn executes_generic_command_and_quotes_arguments() {
        let connector = test_connector(vec![success("remote-result\n")]);
        let mut arguments = Attributes::new();
        arguments.insert("program".into(), "printf".into());
        arguments.insert("argument.0".into(), "%s".into());
        arguments.insert("argument.1".into(), "remote value's text".into());
        let result = connector
            .execute(&Action {
                target: connector.resource_id(),
                capability_id: CapabilityId::from(COMMAND_CAPABILITY),
                operation_id: OperationId::from(RUN_OPERATION),
                arguments,
                requested_by: IdentityId::from("requester"),
            })
            .unwrap();
        assert_eq!(result.output, "remote-result\n");
        assert_eq!(
            shell_command("printf", &["%s", "remote value's text"]),
            "'printf' '%s' 'remote value'\\''s text'"
        );
    }

    #[test]
    fn local_and_ssh_resources_share_registry_and_schema() {
        let registry = InMemoryResourceRegistry::new(Arc::new(NullEventBus));
        let mut connectors = ConnectorManager::new();
        connectors.add(Arc::new(LocalConnector)).unwrap();
        connectors
            .add(Arc::new(test_connector(vec![success(DISCOVERY_OUTPUT)])))
            .unwrap();
        connectors.discover_into(&registry).unwrap();
        let resources = registry.list();
        assert_eq!(resources.len(), 2);
        assert!(resources
            .iter()
            .all(|resource| resource.kind == ResourceKind::from("compute-node")));
        assert!(resources.iter().all(|resource| {
            resource
                .capabilities
                .iter()
                .any(|capability| capability.id == CapabilityId::from(COMMAND_CAPABILITY))
        }));
    }

    #[test]
    fn validates_configuration_without_exposing_credentials() {
        let mut config = SshConfig::new("-invalid", "user", IdentityId::from("owner"));
        assert!(SshConnector::new(config.clone()).is_err());
        config.host = "linux.example".into();
        config.username = "invalid user".into();
        assert!(SshConnector::new(config).is_err());
    }

    #[test]
    fn openssh_transport_enforces_noninteractive_host_key_policy() {
        let mut config = SshConfig::new("linux.example", "user", IdentityId::from("owner"));
        config.known_hosts_file = Some(PathBuf::from("known hosts"));
        config.identity_file = Some(PathBuf::from("identity key"));
        let transport = OpenSshTransport { config };
        let command = transport.command("'printf' '%s' 'ok'");
        let arguments = command
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();

        for required in [
            "BatchMode=yes",
            "NumberOfPasswordPrompts=0",
            "StrictHostKeyChecking=yes",
            "UserKnownHostsFile=known hosts",
            "IdentitiesOnly=yes",
        ] {
            assert!(arguments.iter().any(|argument| argument == required));
        }
    }

    #[test]
    #[ignore = "requires explicitly configured live SSH host"]
    fn live_ssh_discovery_and_command() {
        let host = std::env::var("PROS_LIVE_SSH_HOST").expect("missing PROS_LIVE_SSH_HOST");
        let username =
            std::env::var("PROS_LIVE_SSH_USERNAME").expect("missing PROS_LIVE_SSH_USERNAME");
        let port = std::env::var("PROS_LIVE_SSH_PORT")
            .expect("missing PROS_LIVE_SSH_PORT")
            .parse::<u16>()
            .expect("invalid PROS_LIVE_SSH_PORT");
        let identity_file = std::env::var_os("PROS_LIVE_SSH_IDENTITY_FILE")
            .map(PathBuf::from)
            .expect("missing PROS_LIVE_SSH_IDENTITY_FILE");
        let known_hosts_file = std::env::var_os("PROS_LIVE_SSH_KNOWN_HOSTS_FILE")
            .map(PathBuf::from)
            .expect("missing PROS_LIVE_SSH_KNOWN_HOSTS_FILE");

        let mut config = SshConfig::new(host, username, IdentityId::from("local-user"));
        config.port = port;
        config.identity_file = Some(identity_file);
        config.known_hosts_file = Some(known_hosts_file);
        config.access = AccessKind::Mine;
        let connector = SshConnector::new(config).expect("live SSH configuration must be valid");

        let resource = connector
            .discover()
            .expect("live SSH discovery failed")
            .into_iter()
            .next()
            .expect("live SSH discovery returned no resource");
        println!("LIVE_RESOURCE={resource:#?}");

        let mut arguments = Attributes::new();
        arguments.insert("program".into(), "printf".into());
        arguments.insert("argument.0".into(), "hello-from-pros".into());
        let action = Action {
            target: resource.id.clone(),
            capability_id: CapabilityId::from(COMMAND_CAPABILITY),
            operation_id: OperationId::from(RUN_OPERATION),
            arguments,
            requested_by: IdentityId::from("local-user"),
        };
        println!("LIVE_ACTION={action:#?}");

        let result = connector
            .execute(&action)
            .expect("live SSH command execution failed");
        println!("LIVE_ACTION_RESULT={result:#?}");
        assert_eq!(result.output, "hello-from-pros");
        assert_eq!(
            result.attributes.get("exit_code"),
            Some(&AttributeValue::Integer(0))
        );
    }
}
