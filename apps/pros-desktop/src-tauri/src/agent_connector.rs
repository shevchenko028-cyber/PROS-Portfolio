use crate::agent_manager::AgentClient;
use pros_core::{Action, ActionResult, Connector, ConnectorId, CoreError, Resource};
use pros_protocol::{AgentRequest, AgentResponse};
use std::sync::Arc;

const LOCAL_CONNECTOR_ID: &str = "local";

/// A transport adapter that preserves the local connector's stable Core identity.
///
/// The Agent is an execution boundary, not a resource provider. Keeping the
/// connector ID as `local` avoids changing stable ResourceIds or leaking the IPC
/// transport into the provider-neutral domain model.
pub struct AgentConnector {
    client: Arc<dyn AgentClient>,
}

impl AgentConnector {
    pub fn new(client: Arc<dyn AgentClient>) -> Self {
        Self { client }
    }

    fn request(&self, request: AgentRequest) -> Result<AgentResponse, CoreError> {
        self.client
            .request(request)
            .map_err(|error| CoreError::Connector(format!("agent transport failed: {error}")))
    }

    fn response_error(code: String, message: String) -> CoreError {
        CoreError::Connector(format!("agent returned {code}: {message}"))
    }
}

impl Connector for AgentConnector {
    fn id(&self) -> ConnectorId {
        LOCAL_CONNECTOR_ID.into()
    }

    fn discover(&self) -> Result<Vec<Resource>, CoreError> {
        match self.request(AgentRequest::DiscoverResources)? {
            AgentResponse::Resources { resources } => {
                Ok(resources.into_iter().map(Into::into).collect())
            }
            AgentResponse::Error { code, message } => Err(Self::response_error(code, message)),
            response => Err(CoreError::Connector(format!(
                "agent returned unexpected discovery response: {response:?}"
            ))),
        }
    }

    fn execute(&self, action: &Action) -> Result<ActionResult, CoreError> {
        match self.request(AgentRequest::ExecuteAction {
            action: action.clone().into(),
        })? {
            AgentResponse::ActionResult { result } => Ok(result.into()),
            AgentResponse::Error { code, message } => Err(Self::response_error(code, message)),
            response => Err(CoreError::Connector(format!(
                "agent returned unexpected action response: {response:?}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pros_core::{
        AccessKind, Action, ActionEngine, Attributes, Capability, InMemoryResourceRegistry,
        NullEventBus, PolicyEngine, ResourceRegistry,
    };
    use pros_protocol::{ActionResultDto, AgentRequest, ResourceDto};
    use std::collections::VecDeque;
    use std::sync::Mutex;

    struct MockAgentClient {
        responses: Mutex<VecDeque<Result<AgentResponse, String>>>,
        requests: Mutex<Vec<AgentRequest>>,
    }

    impl MockAgentClient {
        fn returning(responses: Vec<Result<AgentResponse, String>>) -> Arc<Self> {
            Arc::new(Self {
                responses: Mutex::new(responses.into()),
                requests: Mutex::new(Vec::new()),
            })
        }
    }

    impl AgentClient for MockAgentClient {
        fn request(&self, request: AgentRequest) -> Result<AgentResponse, String> {
            self.requests.lock().unwrap().push(request);
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("mock response missing")
        }
    }

    fn resource(connector_id: &str) -> Resource {
        Resource {
            id: "local:machine".into(),
            connector_id: connector_id.into(),
            kind: "compute-node".into(),
            display_name: "Generic node".into(),
            owner_id: "local-user".into(),
            access: AccessKind::Mine,
            attributes: Attributes::from([("opaque.fact".into(), "value".into())]),
            capabilities: vec![Capability {
                id: "command.execute".into(),
                supported_operations: vec!["run".into()],
                attributes: Attributes::new(),
            }],
        }
    }

    fn action() -> Action {
        Action {
            target: "local:machine".into(),
            capability_id: "command.execute".into(),
            operation_id: "run".into(),
            arguments: Attributes::from([("program".into(), "opaque-program".into())]),
            requested_by: "local-user".into(),
        }
    }

    #[test]
    fn discovery_preserves_generic_resource_identity_and_shape() {
        let expected = resource(LOCAL_CONNECTOR_ID);
        let client = MockAgentClient::returning(vec![Ok(AgentResponse::Resources {
            resources: vec![ResourceDto::from(expected.clone())],
        })]);
        let connector = AgentConnector::new(client.clone());

        assert_eq!(connector.id(), ConnectorId::from(LOCAL_CONNECTOR_ID));
        assert_eq!(connector.discover().unwrap(), vec![expected]);
        assert!(matches!(
            client.requests.lock().unwrap().as_slice(),
            [AgentRequest::DiscoverResources]
        ));
    }

    #[test]
    fn action_is_forwarded_and_result_is_returned() {
        let expected = ActionResult {
            output: "agent-v0.2-local".into(),
            attributes: Attributes::from([("exit_code".into(), 0_i64.into())]),
        };
        let client = MockAgentClient::returning(vec![Ok(AgentResponse::ActionResult {
            result: ActionResultDto::from(expected.clone()),
        })]);
        let connector = AgentConnector::new(client.clone());
        let action = action();

        assert_eq!(connector.execute(&action).unwrap(), expected);
        assert!(matches!(
            client.requests.lock().unwrap().as_slice(),
            [AgentRequest::ExecuteAction { action: forwarded }] if Action::from(forwarded.clone()) == action
        ));
    }

    #[test]
    fn unavailable_agent_is_a_connector_failure() {
        let client = MockAgentClient::returning(vec![Err("sidecar unavailable".into())]);
        let connector = AgentConnector::new(client);

        assert!(matches!(
            connector.discover(),
            Err(CoreError::Connector(message)) if message.contains("sidecar unavailable")
        ));
    }

    #[test]
    fn core_rejects_agent_resource_that_claims_another_connector() {
        let client = MockAgentClient::returning(vec![Ok(AgentResponse::Resources {
            resources: vec![ResourceDto::from(resource("foreign"))],
        })]);
        let connector: Arc<dyn Connector> = Arc::new(AgentConnector::new(client));
        let mut manager = pros_core::ConnectorManager::new();
        manager.add(connector).unwrap();
        let registry = InMemoryResourceRegistry::new(Arc::new(NullEventBus));

        assert!(matches!(
            manager.discover_into(&registry),
            Err(CoreError::ConnectorOwnershipMismatch { .. })
        ));
        assert!(registry.list().is_empty());
    }

    struct AllowPolicy;

    impl PolicyEngine for AllowPolicy {
        fn authorize(&self, _action: &Action, _resource: &Resource) -> Result<(), CoreError> {
            Ok(())
        }
    }

    #[test]
    fn repeated_agent_discovery_upserts_one_stable_resource() {
        let resource = resource(LOCAL_CONNECTOR_ID);
        let response = || {
            Ok(AgentResponse::Resources {
                resources: vec![ResourceDto::from(resource.clone())],
            })
        };
        let client = MockAgentClient::returning(vec![response(), response()]);
        let connector: Arc<dyn Connector> = Arc::new(AgentConnector::new(client));
        let mut manager = pros_core::ConnectorManager::new();
        manager.add(connector).unwrap();
        let registry = InMemoryResourceRegistry::new(Arc::new(NullEventBus));

        manager.discover_into(&registry).unwrap();
        manager.discover_into(&registry).unwrap();

        assert_eq!(registry.list(), vec![resource]);
    }

    #[test]
    fn agent_discovery_cannot_overwrite_another_connectors_resource_id() {
        let incoming = resource(LOCAL_CONNECTOR_ID);
        let client = MockAgentClient::returning(vec![Ok(AgentResponse::Resources {
            resources: vec![ResourceDto::from(incoming)],
        })]);
        let connector: Arc<dyn Connector> = Arc::new(AgentConnector::new(client));
        let mut manager = pros_core::ConnectorManager::new();
        manager.add(connector).unwrap();
        let registry = InMemoryResourceRegistry::new(Arc::new(NullEventBus));
        registry
            .upsert(resource("another-connector"))
            .expect("fixture should register");

        assert!(matches!(
            manager.discover_into(&registry),
            Err(CoreError::ResourceIdCollision { .. })
        ));
        assert_eq!(registry.list()[0].connector_id.0, "another-connector");
    }

    #[test]
    fn action_engine_routes_local_action_through_agent_connector() {
        let resource = resource(LOCAL_CONNECTOR_ID);
        let result = ActionResult {
            output: "agent-v0.2-local".into(),
            attributes: Attributes::from([("exit_code".into(), 0_i64.into())]),
        };
        let client = MockAgentClient::returning(vec![
            Ok(AgentResponse::Resources {
                resources: vec![ResourceDto::from(resource)],
            }),
            Ok(AgentResponse::ActionResult {
                result: ActionResultDto::from(result.clone()),
            }),
        ]);
        let connector: Arc<dyn Connector> = Arc::new(AgentConnector::new(client.clone()));
        let mut manager = pros_core::ConnectorManager::new();
        manager.add(connector).unwrap();
        let registry = InMemoryResourceRegistry::new(Arc::new(NullEventBus));
        manager.discover_into(&registry).unwrap();
        let events = NullEventBus;

        let actual = ActionEngine {
            registry: &registry,
            connectors: &manager,
            policy: &AllowPolicy,
            events: &events,
        }
        .execute(&action())
        .unwrap();

        assert_eq!(actual, result);
        assert!(matches!(
            client.requests.lock().unwrap().as_slice(),
            [
                AgentRequest::DiscoverResources,
                AgentRequest::ExecuteAction { .. }
            ]
        ));
    }
}
