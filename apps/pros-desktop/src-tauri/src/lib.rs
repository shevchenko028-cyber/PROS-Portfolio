#![cfg_attr(test, allow(dead_code, unused_imports))]

mod agent_connector;
mod agent_manager;

use agent_connector::AgentConnector;
use agent_manager::AgentClient;
#[cfg(not(test))]
use agent_manager::AgentManager;
use pros_connector_ssh::{SshConfig, SshConnector};
use pros_core::{
    AccessKind, Action, ActionEngine, ActionResult, AttributeValue, Attributes, Capability,
    Connector, ConnectorManager, CoreError, IdentityId, InMemoryResourceRegistry, NullEventBus,
    PolicyEngine, Resource, ResourceId, ResourceRegistry,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tauri::State;
#[cfg(not(test))]
use tauri::{Manager, RunEvent};

const DESKTOP_IDENTITY: &str = "local-user";

struct OwnerPolicy;

impl PolicyEngine for OwnerPolicy {
    fn authorize(&self, action: &Action, resource: &Resource) -> Result<(), CoreError> {
        if action.requested_by == resource.owner_id {
            return Ok(());
        }
        Err(CoreError::Unauthorized {
            identity_id: action.requested_by.clone(),
            resource_id: resource.id.clone(),
            capability_id: action.capability_id.clone(),
            operation_id: action.operation_id.clone(),
        })
    }
}

struct DesktopState {
    registry: Arc<InMemoryResourceRegistry>,
    connectors: ConnectorManager,
    discovery_connectors: Vec<Arc<dyn Connector>>,
    discovery_errors: RwLock<BTreeMap<String, String>>,
    policy: OwnerPolicy,
    events: NullEventBus,
}

#[derive(Serialize)]
#[serde(untagged)]
enum AttributeView {
    String(String),
    Integer(i64),
    Float(f64),
    Boolean(bool),
}

#[derive(Serialize)]
struct CapabilityView {
    id: String,
    supported_operations: Vec<String>,
    attributes: BTreeMap<String, AttributeView>,
}

#[derive(Serialize)]
struct ResourceView {
    id: String,
    connector_id: String,
    kind: String,
    display_name: String,
    owner_id: String,
    access: &'static str,
    available: bool,
    attributes: BTreeMap<String, AttributeView>,
    capabilities: Vec<CapabilityView>,
}

#[derive(Serialize)]
struct DiscoveryErrorView {
    connector_id: String,
    message: String,
}

#[derive(Serialize)]
struct ResourceSnapshotView {
    resources: Vec<ResourceView>,
    discovery_errors: Vec<DiscoveryErrorView>,
}

#[derive(Deserialize)]
struct RunCommandRequest {
    resource_id: String,
    program: String,
    arguments: Vec<String>,
}

#[derive(Serialize)]
struct ActionResultView {
    output: String,
    attributes: BTreeMap<String, AttributeView>,
}

impl From<AttributeValue> for AttributeView {
    fn from(value: AttributeValue) -> Self {
        match value {
            AttributeValue::String(value) => Self::String(value),
            AttributeValue::Integer(value) => Self::Integer(value),
            AttributeValue::Float(value) => Self::Float(value),
            AttributeValue::Boolean(value) => Self::Boolean(value),
        }
    }
}

fn attribute_views(attributes: Attributes) -> BTreeMap<String, AttributeView> {
    attributes
        .into_iter()
        .map(|(key, value)| (key, value.into()))
        .collect()
}

fn capability_view(capability: Capability) -> CapabilityView {
    CapabilityView {
        id: capability.id.0,
        supported_operations: capability
            .supported_operations
            .into_iter()
            .map(|operation| operation.0)
            .collect(),
        attributes: attribute_views(capability.attributes),
    }
}

fn resource_view(resource: Resource, available: bool) -> ResourceView {
    let access = match resource.access {
        AccessKind::Mine => "Mine",
        AccessKind::Shared => "Shared",
        AccessKind::Rented => "Rented",
    };
    ResourceView {
        id: resource.id.0,
        connector_id: resource.connector_id.0,
        kind: resource.kind.0,
        display_name: resource.display_name,
        owner_id: resource.owner_id.0,
        access,
        available,
        attributes: attribute_views(resource.attributes),
        capabilities: resource
            .capabilities
            .into_iter()
            .map(capability_view)
            .collect(),
    }
}

fn action_result_view(result: ActionResult) -> ActionResultView {
    ActionResultView {
        output: result.output,
        attributes: attribute_views(result.attributes),
    }
}

fn discover_resources(state: &DesktopState) {
    let mut errors = BTreeMap::new();
    for connector in &state.discovery_connectors {
        let connector_id = connector.id().0;
        let mut isolated_manager = ConnectorManager::new();
        let result = isolated_manager
            .add(connector.clone())
            .and_then(|()| isolated_manager.discover_into(state.registry.as_ref()));
        if let Err(error) = result {
            errors.insert(connector_id, error.to_string());
        }
    }
    *state
        .discovery_errors
        .write()
        .expect("discovery error lock poisoned") = errors;
}

fn resource_snapshot(state: &DesktopState) -> ResourceSnapshotView {
    let errors = state
        .discovery_errors
        .read()
        .expect("discovery error lock poisoned");
    let mut resources = state
        .registry
        .list()
        .into_iter()
        .map(|resource| {
            let available = !errors.contains_key(&resource.connector_id.0);
            resource_view(resource, available)
        })
        .collect::<Vec<_>>();
    resources.sort_by(|left, right| left.display_name.cmp(&right.display_name));
    let discovery_errors = errors
        .iter()
        .map(|(connector_id, message)| DiscoveryErrorView {
            connector_id: connector_id.clone(),
            message: message.clone(),
        })
        .collect();
    ResourceSnapshotView {
        resources,
        discovery_errors,
    }
}

fn ssh_connector_from_environment() -> Result<Option<Arc<dyn Connector>>, String> {
    let Some(host) = std::env::var("PROS_SSH_HOST").ok() else {
        return Ok(None);
    };
    let username = std::env::var("PROS_SSH_USERNAME")
        .map_err(|_| "PROS_SSH_USERNAME is required when PROS_SSH_HOST is set".to_owned())?;
    let port = std::env::var("PROS_SSH_PORT")
        .ok()
        .map(|value| {
            value
                .parse::<u16>()
                .map_err(|_| "PROS_SSH_PORT must be a valid port".to_owned())
        })
        .transpose()?
        .unwrap_or(22);
    let identity_file = std::env::var_os("PROS_SSH_IDENTITY_FILE").map(PathBuf::from);
    let known_hosts_file = std::env::var_os("PROS_SSH_KNOWN_HOSTS_FILE").map(PathBuf::from);
    let timeout = std::env::var("PROS_SSH_CONNECT_TIMEOUT_SECONDS")
        .ok()
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| "PROS_SSH_CONNECT_TIMEOUT_SECONDS must be an integer".to_owned())
        })
        .transpose()?
        .unwrap_or(10);

    let mut config = SshConfig::new(host, username, IdentityId::from(DESKTOP_IDENTITY));
    config.port = port;
    config.identity_file = identity_file;
    config.known_hosts_file = known_hosts_file;
    config.connect_timeout = Duration::from_secs(timeout);
    config.access = AccessKind::Mine;
    SshConnector::new(config)
        .map(|connector| Some(Arc::new(connector) as Arc<dyn Connector>))
        .map_err(|error| error.to_string())
}

fn desktop_state(agent_client: Arc<dyn AgentClient>) -> Result<DesktopState, String> {
    let registry = Arc::new(InMemoryResourceRegistry::new(Arc::new(NullEventBus)));
    let mut connectors = ConnectorManager::new();
    let mut discovery_connectors = Vec::new();
    let local: Arc<dyn Connector> = Arc::new(AgentConnector::new(agent_client));
    connectors
        .add(local.clone())
        .map_err(|error| error.to_string())?;
    discovery_connectors.push(local);
    if let Some(connector) = ssh_connector_from_environment()? {
        connectors
            .add(connector.clone())
            .map_err(|error| error.to_string())?;
        discovery_connectors.push(connector);
    }
    let state = DesktopState {
        registry,
        connectors,
        discovery_connectors,
        discovery_errors: RwLock::new(BTreeMap::new()),
        policy: OwnerPolicy,
        events: NullEventBus,
    };
    discover_resources(&state);
    Ok(state)
}

#[tauri::command]
fn list_resources(state: State<'_, Arc<DesktopState>>) -> ResourceSnapshotView {
    resource_snapshot(&state)
}

#[tauri::command]
async fn refresh_resources(
    state: State<'_, Arc<DesktopState>>,
) -> Result<ResourceSnapshotView, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        discover_resources(&state);
        resource_snapshot(&state)
    })
    .await
    .map_err(|error| format!("resource discovery worker failed: {error}"))
}

fn execute_command(
    request: RunCommandRequest,
    state: &DesktopState,
) -> Result<ActionResultView, String> {
    if request.program.trim().is_empty() {
        return Err("program must not be empty".into());
    }
    let mut arguments = Attributes::new();
    arguments.insert("program".into(), request.program.into());
    for (index, value) in request.arguments.into_iter().enumerate() {
        arguments.insert(format!("argument.{index}"), value.into());
    }
    let action = Action {
        target: ResourceId(request.resource_id),
        capability_id: "command.execute".into(),
        operation_id: "run".into(),
        arguments,
        requested_by: DESKTOP_IDENTITY.into(),
    };
    ActionEngine {
        registry: state.registry.as_ref(),
        connectors: &state.connectors,
        policy: &state.policy,
        events: &state.events,
    }
    .execute(&action)
    .map(action_result_view)
    .map_err(|error| error.to_string())
}

#[tauri::command]
async fn run_command(
    request: RunCommandRequest,
    state: State<'_, Arc<DesktopState>>,
) -> Result<ActionResultView, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || execute_command(request, &state))
        .await
        .map_err(|error| format!("action worker failed: {error}"))?
}

#[cfg(not(test))]
pub fn run() {
    let agent_manager =
        Arc::new(AgentManager::new().expect("local enrollment authority initialization failed"));
    let state = desktop_state(agent_manager.clone()).expect("desktop resource discovery failed");
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(Arc::new(state))
        .manage(agent_manager)
        .setup(|app| {
            if let Err(error) = app.state::<Arc<AgentManager>>().start(app.handle().clone()) {
                eprintln!("pros-agent manager did not start: {error}");
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            list_resources,
            refresh_resources,
            run_command
        ])
        .build(tauri::generate_context!())
        .expect("desktop runtime build failed")
        .run(|app, event| {
            if let RunEvent::ExitRequested { api, code, .. } = event {
                let manager = app.state::<Arc<AgentManager>>();
                if manager.request_shutdown(app.clone(), code.unwrap_or(0)) {
                    api.prevent_exit();
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use pros_protocol::{AgentRequest, AgentResponse};

    fn generic_resource(connector_id: &str, resource_id: &str) -> Resource {
        Resource {
            id: resource_id.into(),
            connector_id: connector_id.into(),
            kind: "compute-node".into(),
            display_name: "Generic node".into(),
            owner_id: DESKTOP_IDENTITY.into(),
            access: AccessKind::Mine,
            attributes: Attributes::from([("stable.fact".into(), "value".into())]),
            capabilities: vec![Capability {
                id: "command.execute".into(),
                supported_operations: vec!["run".into()],
                attributes: Attributes::new(),
            }],
        }
    }

    #[test]
    fn resource_view_is_provider_neutral() {
        let resource = generic_resource("generic", "generic:node");
        let view = resource_view(resource, true);
        assert_eq!(view.kind, "compute-node");
        assert!(view.available);
        assert!(view
            .capabilities
            .iter()
            .any(|capability| capability.id == "command.execute"));
    }

    #[test]
    fn owner_policy_uses_identity_metadata() {
        let resource = generic_resource("generic", "generic:node");
        let action = Action {
            target: resource.id.clone(),
            capability_id: "command.execute".into(),
            operation_id: "run".into(),
            arguments: Attributes::new(),
            requested_by: resource.owner_id.clone(),
        };
        assert!(OwnerPolicy.authorize(&action, &resource).is_ok());
    }

    struct FailingConnector;

    struct StaticConnector;

    struct UnavailableAgent;

    impl AgentClient for UnavailableAgent {
        fn request(&self, _request: AgentRequest) -> Result<AgentResponse, String> {
            Err("pros-agent is unavailable".into())
        }
    }

    impl Connector for StaticConnector {
        fn id(&self) -> pros_core::ConnectorId {
            "available-path".into()
        }

        fn discover(&self) -> Result<Vec<Resource>, CoreError> {
            Ok(vec![generic_resource(
                "available-path",
                "available-path:node",
            )])
        }

        fn execute(&self, _action: &Action) -> Result<ActionResult, CoreError> {
            Ok(ActionResult {
                output: "ok".into(),
                attributes: Attributes::new(),
            })
        }
    }

    impl Connector for FailingConnector {
        fn id(&self) -> pros_core::ConnectorId {
            "unavailable-path".into()
        }

        fn discover(&self) -> Result<Vec<Resource>, CoreError> {
            Err(CoreError::Connector("discovery unavailable".into()))
        }

        fn execute(&self, _action: &Action) -> Result<ActionResult, CoreError> {
            Err(CoreError::Connector("execution unavailable".into()))
        }
    }

    #[test]
    fn discovery_failure_does_not_hide_successful_resources() {
        let registry = Arc::new(InMemoryResourceRegistry::new(Arc::new(NullEventBus)));
        let available: Arc<dyn Connector> = Arc::new(StaticConnector);
        let failing: Arc<dyn Connector> = Arc::new(FailingConnector);
        let mut connectors = ConnectorManager::new();
        connectors.add(available.clone()).unwrap();
        connectors.add(failing.clone()).unwrap();
        let state = DesktopState {
            registry,
            connectors,
            discovery_connectors: vec![available, failing],
            discovery_errors: RwLock::new(BTreeMap::new()),
            policy: OwnerPolicy,
            events: NullEventBus,
        };

        discover_resources(&state);
        let snapshot = resource_snapshot(&state);

        assert!(snapshot.resources.iter().any(|resource| resource.available));
        assert_eq!(snapshot.discovery_errors.len(), 1);
        assert_eq!(
            snapshot.discovery_errors[0].connector_id,
            "unavailable-path"
        );
    }

    #[test]
    fn unavailable_agent_does_not_hide_non_agent_resource_paths() {
        let registry = Arc::new(InMemoryResourceRegistry::new(Arc::new(NullEventBus)));
        let agent: Arc<dyn Connector> = Arc::new(AgentConnector::new(Arc::new(UnavailableAgent)));
        let available: Arc<dyn Connector> = Arc::new(StaticConnector);
        let mut connectors = ConnectorManager::new();
        connectors.add(agent.clone()).unwrap();
        connectors.add(available.clone()).unwrap();
        let state = DesktopState {
            registry,
            connectors,
            discovery_connectors: vec![agent, available],
            discovery_errors: RwLock::new(BTreeMap::new()),
            policy: OwnerPolicy,
            events: NullEventBus,
        };

        discover_resources(&state);
        let snapshot = resource_snapshot(&state);

        assert_eq!(snapshot.resources.len(), 1);
        assert_eq!(snapshot.resources[0].connector_id, "available-path");
        assert!(snapshot.resources[0].available);
        assert_eq!(snapshot.discovery_errors.len(), 1);
        assert_eq!(snapshot.discovery_errors[0].connector_id, "local");
    }
}
