//! Provider-neutral domain types and orchestration contracts.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};

macro_rules! string_id {
    ($name:ident) => {
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub struct $name(pub String);

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_owned())
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value)
            }
        }
    };
}

string_id!(ResourceId);
string_id!(ConnectorId);
string_id!(IdentityId);
string_id!(CapabilityId);
string_id!(ResourceKind);
string_id!(OperationId);
string_id!(WorkspaceId);

#[derive(Clone, Debug, PartialEq)]
pub enum AttributeValue {
    String(String),
    Integer(i64),
    Float(f64),
    Boolean(bool),
}

impl From<&str> for AttributeValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for AttributeValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<i64> for AttributeValue {
    fn from(value: i64) -> Self {
        Self::Integer(value)
    }
}

impl From<f64> for AttributeValue {
    fn from(value: f64) -> Self {
        Self::Float(value)
    }
}

impl From<bool> for AttributeValue {
    fn from(value: bool) -> Self {
        Self::Boolean(value)
    }
}

pub type Attributes = HashMap<String, AttributeValue>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessKind {
    Mine,
    Shared,
    Rented,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub id: IdentityId,
    pub display_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permission {
    pub identity_id: IdentityId,
    pub capability_id: CapabilityId,
    pub operation_id: OperationId,
    pub allowed: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Capability {
    pub id: CapabilityId,
    pub supported_operations: Vec<OperationId>,
    pub attributes: Attributes,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Resource {
    pub id: ResourceId,
    pub connector_id: ConnectorId,
    pub kind: ResourceKind,
    pub display_name: String,
    pub owner_id: IdentityId,
    pub access: AccessKind,
    pub attributes: Attributes,
    pub capabilities: Vec<Capability>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Workspace {
    pub id: WorkspaceId,
    pub name: String,
    pub resource_ids: Vec<ResourceId>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Action {
    pub target: ResourceId,
    pub capability_id: CapabilityId,
    pub operation_id: OperationId,
    pub arguments: Attributes,
    pub requested_by: IdentityId,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionResult {
    pub output: String,
    pub attributes: Attributes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResourceEvent {
    Added(ResourceId),
    Updated(ResourceId),
    Removed(ResourceId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionEvent {
    Started(ResourceId),
    Succeeded(ResourceId),
    Failed {
        resource_id: ResourceId,
        reason: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Resource(ResourceEvent),
    Action(ActionEvent),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoreError {
    ResourceNotFound(ResourceId),
    CapabilityUnavailable(CapabilityId),
    OperationUnavailable {
        capability_id: CapabilityId,
        operation_id: OperationId,
    },
    ConnectorUnavailable(ConnectorId),
    DuplicateConnector(ConnectorId),
    ConnectorOwnershipMismatch {
        connector_id: ConnectorId,
        resource_id: ResourceId,
        claimed_connector_id: ConnectorId,
    },
    ResourceIdCollision {
        resource_id: ResourceId,
        existing_connector_id: ConnectorId,
        incoming_connector_id: ConnectorId,
    },
    Unauthorized {
        identity_id: IdentityId,
        resource_id: ResourceId,
        capability_id: CapabilityId,
        operation_id: OperationId,
    },
    Connector(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CoreError {}

pub trait EventBus: Send + Sync {
    fn publish(&self, event: Event);
}

pub struct NullEventBus;

impl EventBus for NullEventBus {
    fn publish(&self, _event: Event) {}
}

pub trait PolicyEngine: Send + Sync {
    fn authorize(&self, action: &Action, resource: &Resource) -> Result<(), CoreError>;
}

pub trait Connector: Send + Sync {
    fn id(&self) -> ConnectorId;
    fn discover(&self) -> Result<Vec<Resource>, CoreError>;
    fn execute(&self, action: &Action) -> Result<ActionResult, CoreError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpsertOutcome {
    Added,
    Updated,
    Unchanged,
}

pub trait ResourceRegistry: Send + Sync {
    fn upsert(&self, resource: Resource) -> Result<UpsertOutcome, CoreError>;
    fn remove(&self, id: &ResourceId) -> Result<Option<Resource>, CoreError>;
    fn get(&self, id: &ResourceId) -> Option<Resource>;
    fn list(&self) -> Vec<Resource>;
}

pub struct InMemoryResourceRegistry {
    resources: RwLock<HashMap<ResourceId, Resource>>,
    events: Arc<dyn EventBus>,
}

impl InMemoryResourceRegistry {
    pub fn new(events: Arc<dyn EventBus>) -> Self {
        Self {
            resources: RwLock::new(HashMap::new()),
            events,
        }
    }
}

impl ResourceRegistry for InMemoryResourceRegistry {
    fn upsert(&self, resource: Resource) -> Result<UpsertOutcome, CoreError> {
        let id = resource.id.clone();
        let mut resources = self.resources.write().expect("registry lock poisoned");
        let outcome = match resources.get(&id) {
            Some(existing) if existing.connector_id != resource.connector_id => {
                return Err(CoreError::ResourceIdCollision {
                    resource_id: id,
                    existing_connector_id: existing.connector_id.clone(),
                    incoming_connector_id: resource.connector_id,
                });
            }
            Some(existing) if existing == &resource => UpsertOutcome::Unchanged,
            Some(_) => {
                resources.insert(id.clone(), resource);
                UpsertOutcome::Updated
            }
            None => {
                resources.insert(id.clone(), resource);
                UpsertOutcome::Added
            }
        };
        drop(resources);
        match outcome {
            UpsertOutcome::Added => self
                .events
                .publish(Event::Resource(ResourceEvent::Added(id))),
            UpsertOutcome::Updated => self
                .events
                .publish(Event::Resource(ResourceEvent::Updated(id))),
            UpsertOutcome::Unchanged => {}
        }
        Ok(outcome)
    }

    fn remove(&self, id: &ResourceId) -> Result<Option<Resource>, CoreError> {
        let removed = self
            .resources
            .write()
            .expect("registry lock poisoned")
            .remove(id);
        if removed.is_some() {
            self.events
                .publish(Event::Resource(ResourceEvent::Removed(id.clone())));
        }
        Ok(removed)
    }

    fn get(&self, id: &ResourceId) -> Option<Resource> {
        self.resources
            .read()
            .expect("registry lock poisoned")
            .get(id)
            .cloned()
    }

    fn list(&self) -> Vec<Resource> {
        self.resources
            .read()
            .expect("registry lock poisoned")
            .values()
            .cloned()
            .collect()
    }
}

pub struct ConnectorManager {
    connectors: HashMap<ConnectorId, Arc<dyn Connector>>,
}

impl ConnectorManager {
    pub fn new() -> Self {
        Self {
            connectors: HashMap::new(),
        }
    }

    pub fn add(&mut self, connector: Arc<dyn Connector>) -> Result<(), CoreError> {
        let id = connector.id();
        if self.connectors.contains_key(&id) {
            return Err(CoreError::DuplicateConnector(id));
        }
        self.connectors.insert(id, connector);
        Ok(())
    }

    pub fn discover_into(&self, registry: &dyn ResourceRegistry) -> Result<(), CoreError> {
        for connector in self.connectors.values() {
            let connector_id = connector.id();
            let resources = connector.discover()?;
            for resource in &resources {
                if resource.connector_id != connector_id {
                    return Err(CoreError::ConnectorOwnershipMismatch {
                        connector_id,
                        resource_id: resource.id.clone(),
                        claimed_connector_id: resource.connector_id.clone(),
                    });
                }
            }
            for resource in resources {
                registry.upsert(resource)?;
            }
        }
        Ok(())
    }

    pub fn connector(&self, id: &ConnectorId) -> Option<Arc<dyn Connector>> {
        self.connectors.get(id).cloned()
    }
}

impl Default for ConnectorManager {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ActionEngine<'a> {
    pub registry: &'a dyn ResourceRegistry,
    pub connectors: &'a ConnectorManager,
    pub policy: &'a dyn PolicyEngine,
    pub events: &'a dyn EventBus,
}

impl ActionEngine<'_> {
    pub fn execute(&self, action: &Action) -> Result<ActionResult, CoreError> {
        let resource = self
            .registry
            .get(&action.target)
            .ok_or_else(|| CoreError::ResourceNotFound(action.target.clone()))?;

        let capability = resource
            .capabilities
            .iter()
            .find(|capability| capability.id == action.capability_id)
            .ok_or_else(|| CoreError::CapabilityUnavailable(action.capability_id.clone()))?;

        if !capability
            .supported_operations
            .contains(&action.operation_id)
        {
            return Err(CoreError::OperationUnavailable {
                capability_id: action.capability_id.clone(),
                operation_id: action.operation_id.clone(),
            });
        }

        self.policy.authorize(action, &resource)?;

        let connector = self
            .connectors
            .connector(&resource.connector_id)
            .ok_or_else(|| CoreError::ConnectorUnavailable(resource.connector_id.clone()))?;

        self.events
            .publish(Event::Action(ActionEvent::Started(action.target.clone())));
        match connector.execute(action) {
            Ok(result) => {
                self.events
                    .publish(Event::Action(ActionEvent::Succeeded(action.target.clone())));
                Ok(result)
            }
            Err(error) => {
                self.events.publish(Event::Action(ActionEvent::Failed {
                    resource_id: action.target.clone(),
                    reason: error.to_string(),
                }));
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingEventBus {
        events: Mutex<Vec<Event>>,
    }

    impl EventBus for RecordingEventBus {
        fn publish(&self, event: Event) {
            self.events.lock().expect("event lock poisoned").push(event);
        }
    }

    struct TestConnector {
        id: ConnectorId,
        resource: Resource,
        execute_count: Arc<AtomicUsize>,
        authorization_count: Option<Arc<AtomicUsize>>,
    }

    impl Connector for TestConnector {
        fn id(&self) -> ConnectorId {
            self.id.clone()
        }

        fn discover(&self) -> Result<Vec<Resource>, CoreError> {
            Ok(vec![self.resource.clone()])
        }

        fn execute(&self, _action: &Action) -> Result<ActionResult, CoreError> {
            if let Some(authorization_count) = &self.authorization_count {
                assert_eq!(authorization_count.load(Ordering::SeqCst), 1);
            }
            self.execute_count.fetch_add(1, Ordering::SeqCst);
            Ok(ActionResult {
                output: "done".into(),
                attributes: Attributes::new(),
            })
        }
    }

    struct TestPolicy {
        allow: bool,
        authorization_count: Arc<AtomicUsize>,
    }

    impl PolicyEngine for TestPolicy {
        fn authorize(&self, action: &Action, resource: &Resource) -> Result<(), CoreError> {
            self.authorization_count.fetch_add(1, Ordering::SeqCst);
            if self.allow {
                Ok(())
            } else {
                Err(CoreError::Unauthorized {
                    identity_id: action.requested_by.clone(),
                    resource_id: resource.id.clone(),
                    capability_id: action.capability_id.clone(),
                    operation_id: action.operation_id.clone(),
                })
            }
        }
    }

    fn resource(id: &str, connector_id: &str, access: AccessKind, display_name: &str) -> Resource {
        Resource {
            id: ResourceId::from(id),
            connector_id: ConnectorId::from(connector_id),
            kind: ResourceKind::from("compute-node"),
            display_name: display_name.into(),
            owner_id: IdentityId::from("owner"),
            access,
            attributes: Attributes::new(),
            capabilities: vec![Capability {
                id: CapabilityId::from("command.execute"),
                supported_operations: vec![OperationId::from("run")],
                attributes: Attributes::new(),
            }],
        }
    }

    fn action(target: &str) -> Action {
        Action {
            target: ResourceId::from(target),
            capability_id: CapabilityId::from("command.execute"),
            operation_id: OperationId::from("run"),
            arguments: Attributes::new(),
            requested_by: IdentityId::from("requester"),
        }
    }

    #[test]
    fn authorization_occurs_before_connector_dispatch() {
        let authorization_count = Arc::new(AtomicUsize::new(0));
        let execute_count = Arc::new(AtomicUsize::new(0));
        let registry = InMemoryResourceRegistry::new(Arc::new(NullEventBus));
        registry
            .upsert(resource("node", "connector", AccessKind::Mine, "node"))
            .unwrap();
        let mut connectors = ConnectorManager::new();
        connectors
            .add(Arc::new(TestConnector {
                id: ConnectorId::from("connector"),
                resource: resource("node", "connector", AccessKind::Mine, "node"),
                execute_count: execute_count.clone(),
                authorization_count: Some(authorization_count.clone()),
            }))
            .unwrap();
        let policy = TestPolicy {
            allow: true,
            authorization_count: authorization_count.clone(),
        };
        let engine = ActionEngine {
            registry: &registry,
            connectors: &connectors,
            policy: &policy,
            events: &NullEventBus,
        };

        engine.execute(&action("node")).unwrap();

        assert_eq!(authorization_count.load(Ordering::SeqCst), 1);
        assert_eq!(execute_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn unauthorized_actions_never_reach_connector_execute() {
        let execute_count = Arc::new(AtomicUsize::new(0));
        let registry = InMemoryResourceRegistry::new(Arc::new(NullEventBus));
        registry
            .upsert(resource("node", "connector", AccessKind::Mine, "node"))
            .unwrap();
        let mut connectors = ConnectorManager::new();
        connectors
            .add(Arc::new(TestConnector {
                id: ConnectorId::from("connector"),
                resource: resource("node", "connector", AccessKind::Mine, "node"),
                execute_count: execute_count.clone(),
                authorization_count: None,
            }))
            .unwrap();
        let policy = TestPolicy {
            allow: false,
            authorization_count: Arc::new(AtomicUsize::new(0)),
        };
        let engine = ActionEngine {
            registry: &registry,
            connectors: &connectors,
            policy: &policy,
            events: &NullEventBus,
        };

        assert!(matches!(
            engine.execute(&action("node")),
            Err(CoreError::Unauthorized { .. })
        ));
        assert_eq!(execute_count.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn repeated_discovery_updates_an_existing_resource() {
        let registry = InMemoryResourceRegistry::new(Arc::new(NullEventBus));
        let first = resource("stable", "connector", AccessKind::Mine, "before");
        let updated = resource("stable", "connector", AccessKind::Mine, "after");

        assert_eq!(registry.upsert(first).unwrap(), UpsertOutcome::Added);
        assert_eq!(registry.upsert(updated).unwrap(), UpsertOutcome::Updated);
        assert_eq!(registry.list().len(), 1);
        assert_eq!(
            registry
                .get(&ResourceId::from("stable"))
                .unwrap()
                .display_name,
            "after"
        );
    }

    #[test]
    fn connector_cannot_claim_another_connectors_resource() {
        let registry = InMemoryResourceRegistry::new(Arc::new(NullEventBus));
        let mut connectors = ConnectorManager::new();
        connectors
            .add(Arc::new(TestConnector {
                id: ConnectorId::from("actual"),
                resource: resource("node", "claimed", AccessKind::Mine, "node"),
                execute_count: Arc::new(AtomicUsize::new(0)),
                authorization_count: None,
            }))
            .unwrap();

        assert!(matches!(
            connectors.discover_into(&registry),
            Err(CoreError::ConnectorOwnershipMismatch {
                connector_id,
                claimed_connector_id,
                ..
            }) if connector_id == ConnectorId::from("actual")
                && claimed_connector_id == ConnectorId::from("claimed")
        ));
        assert!(registry.list().is_empty());
    }

    #[test]
    fn one_connector_cannot_overwrite_anothers_resource_id() {
        let registry = InMemoryResourceRegistry::new(Arc::new(NullEventBus));
        registry
            .upsert(resource("stable", "first", AccessKind::Mine, "first"))
            .unwrap();

        assert!(matches!(
            registry.upsert(resource("stable", "second", AccessKind::Mine, "second")),
            Err(CoreError::ResourceIdCollision {
                existing_connector_id,
                incoming_connector_id,
                ..
            }) if existing_connector_id == ConnectorId::from("first")
                && incoming_connector_id == ConnectorId::from("second")
        ));
        assert_eq!(
            registry
                .get(&ResourceId::from("stable"))
                .unwrap()
                .display_name,
            "first"
        );
    }

    #[test]
    fn identical_rediscovery_is_unchanged_and_emits_no_update() {
        let events = Arc::new(RecordingEventBus::default());
        let registry = InMemoryResourceRegistry::new(events.clone());
        let discovered = resource("stable", "connector", AccessKind::Mine, "node");

        assert_eq!(
            registry.upsert(discovered.clone()).unwrap(),
            UpsertOutcome::Added
        );
        assert_eq!(
            registry.upsert(discovered).unwrap(),
            UpsertOutcome::Unchanged
        );
        assert_eq!(
            events
                .events
                .lock()
                .expect("event lock poisoned")
                .as_slice(),
            &[Event::Resource(ResourceEvent::Added(ResourceId::from(
                "stable"
            )))]
        );
    }

    #[test]
    fn unsupported_operation_never_reaches_policy_or_connector() {
        let authorization_count = Arc::new(AtomicUsize::new(0));
        let execute_count = Arc::new(AtomicUsize::new(0));
        let registry = InMemoryResourceRegistry::new(Arc::new(NullEventBus));
        registry
            .upsert(resource("node", "connector", AccessKind::Mine, "node"))
            .unwrap();
        let mut connectors = ConnectorManager::new();
        connectors
            .add(Arc::new(TestConnector {
                id: ConnectorId::from("connector"),
                resource: resource("node", "connector", AccessKind::Mine, "node"),
                execute_count: execute_count.clone(),
                authorization_count: None,
            }))
            .unwrap();
        let policy = TestPolicy {
            allow: true,
            authorization_count: authorization_count.clone(),
        };
        let engine = ActionEngine {
            registry: &registry,
            connectors: &connectors,
            policy: &policy,
            events: &NullEventBus,
        };
        let mut unsupported = action("node");
        unsupported.operation_id = OperationId::from("unsupported");

        assert!(matches!(
            engine.execute(&unsupported),
            Err(CoreError::OperationUnavailable { .. })
        ));
        assert_eq!(authorization_count.load(Ordering::SeqCst), 0);
        assert_eq!(execute_count.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn permission_policy_is_independent_from_discovered_resource_data() {
        let authorization_count = Arc::new(AtomicUsize::new(0));
        let execute_count = Arc::new(AtomicUsize::new(0));
        let registry = InMemoryResourceRegistry::new(Arc::new(NullEventBus));
        let mut connectors = ConnectorManager::new();
        connectors
            .add(Arc::new(TestConnector {
                id: ConnectorId::from("connector"),
                resource: resource("node", "connector", AccessKind::Shared, "node"),
                execute_count: execute_count.clone(),
                authorization_count: Some(authorization_count.clone()),
            }))
            .unwrap();
        connectors.discover_into(&registry).unwrap();
        let policy = TestPolicy {
            allow: true,
            authorization_count: authorization_count.clone(),
        };
        let engine = ActionEngine {
            registry: &registry,
            connectors: &connectors,
            policy: &policy,
            events: &NullEventBus,
        };

        engine.execute(&action("node")).unwrap();
        assert_eq!(authorization_count.load(Ordering::SeqCst), 1);
        assert_eq!(execute_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn duplicate_connector_ids_are_rejected() {
        let count = Arc::new(AtomicUsize::new(0));
        let mut connectors = ConnectorManager::new();
        let make_connector = || TestConnector {
            id: ConnectorId::from("duplicate"),
            resource: resource("node", "duplicate", AccessKind::Mine, "node"),
            execute_count: count.clone(),
            authorization_count: None,
        };

        connectors.add(Arc::new(make_connector())).unwrap();
        assert!(matches!(
            connectors.add(Arc::new(make_connector())),
            Err(CoreError::DuplicateConnector(id)) if id == ConnectorId::from("duplicate")
        ));
    }

    #[test]
    fn access_relationships_use_the_identical_resource_type() {
        let resources = [AccessKind::Mine, AccessKind::Shared, AccessKind::Rented]
            .into_iter()
            .enumerate()
            .map(|(index, access)| resource(&format!("node:{index}"), "connector", access, "node"))
            .collect::<Vec<_>>();

        assert!(resources
            .iter()
            .all(|item| item.kind == ResourceKind::from("compute-node")));
    }

    #[test]
    fn connector_identifiers_are_provider_neutral_and_opaque() {
        let registry = InMemoryResourceRegistry::new(Arc::new(NullEventBus));
        let mut connectors = ConnectorManager::new();
        for (connector_id, resource_id) in [
            ("arbitrary-connector-a", "a:node"),
            ("future-protocol-b", "b:node"),
        ] {
            connectors
                .add(Arc::new(TestConnector {
                    id: ConnectorId::from(connector_id),
                    resource: resource(resource_id, connector_id, AccessKind::Shared, resource_id),
                    execute_count: Arc::new(AtomicUsize::new(0)),
                    authorization_count: None,
                }))
                .unwrap();
        }

        connectors.discover_into(&registry).unwrap();
        assert_eq!(registry.list().len(), 2);
    }
}
