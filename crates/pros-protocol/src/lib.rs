//! Versioned, provider-neutral JSON Lines protocol for desktop/agent IPC.

use pros_core::{
    AccessKind, Action, ActionResult, AttributeValue, Attributes, Capability, CapabilityId,
    ConnectorId, IdentityId, OperationId, Resource, ResourceId, ResourceKind,
};
use pros_enrollment::{EnrollmentGrant, EnrollmentRecord, EnrollmentStatus};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub protocol_version: u32,
    pub request_id: String,
    pub request: AgentRequest,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentRequest {
    Hello,
    Ping,
    GetStatus,
    GetNodeIdentity,
    GetEnrollmentStatus,
    EnrollNode { grant: EnrollmentGrant },
    DiscoverResources,
    ExecuteAction { action: ActionDto },
    Shutdown,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    pub protocol_version: u32,
    pub request_id: String,
    pub response: AgentResponse,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentResponse {
    Hello { status: AgentStatus },
    Pong,
    Status { status: AgentStatus },
    NodeIdentity { identity: NodeIdentityDto },
    EnrollmentStatus { status: EnrollmentStatus },
    EnrollmentAccepted { record: Box<EnrollmentRecord> },
    Resources { resources: Vec<ResourceDto> },
    ActionResult { result: ActionResultDto },
    Ack,
    Error { code: String, message: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStatus {
    pub protocol_version: u32,
    pub agent_version: String,
    pub mode: AgentMode,
    pub state: AgentState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentMode {
    App,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentState {
    Ready,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeIdentityDto {
    pub node_id: String,
    pub key_algorithm: String,
    pub public_key: String,
    pub public_key_fingerprint: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AttributeDto {
    String(String),
    Integer(i64),
    Float(f64),
    Boolean(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessDto {
    Mine,
    Shared,
    Rented,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CapabilityDto {
    pub id: String,
    pub supported_operations: Vec<String>,
    pub attributes: BTreeMap<String, AttributeDto>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ResourceDto {
    pub id: String,
    pub connector_id: String,
    pub kind: String,
    pub display_name: String,
    pub owner_id: String,
    pub access: AccessDto,
    pub attributes: BTreeMap<String, AttributeDto>,
    pub capabilities: Vec<CapabilityDto>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActionDto {
    pub target: String,
    pub capability_id: String,
    pub operation_id: String,
    pub arguments: BTreeMap<String, AttributeDto>,
    pub requested_by: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActionResultDto {
    pub output: String,
    pub attributes: BTreeMap<String, AttributeDto>,
}

impl RequestEnvelope {
    pub fn new(request_id: impl Into<String>, request: AgentRequest) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            request_id: request_id.into(),
            request,
        }
    }
}

impl ResponseEnvelope {
    pub fn new(request_id: impl Into<String>, response: AgentResponse) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            request_id: request_id.into(),
            response,
        }
    }

    pub fn error(
        request_id: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::new(
            request_id,
            AgentResponse::Error {
                code: code.into(),
                message: message.into(),
            },
        )
    }
}

fn attributes_to_dto(attributes: Attributes) -> BTreeMap<String, AttributeDto> {
    attributes
        .into_iter()
        .map(|(key, value)| (key, value.into()))
        .collect()
}

fn attributes_from_dto(attributes: BTreeMap<String, AttributeDto>) -> Attributes {
    attributes
        .into_iter()
        .map(|(key, value)| (key, value.into()))
        .collect()
}

impl From<AttributeValue> for AttributeDto {
    fn from(value: AttributeValue) -> Self {
        match value {
            AttributeValue::String(value) => Self::String(value),
            AttributeValue::Integer(value) => Self::Integer(value),
            AttributeValue::Float(value) => Self::Float(value),
            AttributeValue::Boolean(value) => Self::Boolean(value),
        }
    }
}

impl From<AttributeDto> for AttributeValue {
    fn from(value: AttributeDto) -> Self {
        match value {
            AttributeDto::String(value) => Self::String(value),
            AttributeDto::Integer(value) => Self::Integer(value),
            AttributeDto::Float(value) => Self::Float(value),
            AttributeDto::Boolean(value) => Self::Boolean(value),
        }
    }
}

impl From<AccessKind> for AccessDto {
    fn from(value: AccessKind) -> Self {
        match value {
            AccessKind::Mine => Self::Mine,
            AccessKind::Shared => Self::Shared,
            AccessKind::Rented => Self::Rented,
        }
    }
}

impl From<AccessDto> for AccessKind {
    fn from(value: AccessDto) -> Self {
        match value {
            AccessDto::Mine => Self::Mine,
            AccessDto::Shared => Self::Shared,
            AccessDto::Rented => Self::Rented,
        }
    }
}

impl From<Capability> for CapabilityDto {
    fn from(value: Capability) -> Self {
        Self {
            id: value.id.0,
            supported_operations: value
                .supported_operations
                .into_iter()
                .map(|operation| operation.0)
                .collect(),
            attributes: attributes_to_dto(value.attributes),
        }
    }
}

impl From<CapabilityDto> for Capability {
    fn from(value: CapabilityDto) -> Self {
        Self {
            id: CapabilityId(value.id),
            supported_operations: value
                .supported_operations
                .into_iter()
                .map(OperationId)
                .collect(),
            attributes: attributes_from_dto(value.attributes),
        }
    }
}

impl From<Resource> for ResourceDto {
    fn from(value: Resource) -> Self {
        Self {
            id: value.id.0,
            connector_id: value.connector_id.0,
            kind: value.kind.0,
            display_name: value.display_name,
            owner_id: value.owner_id.0,
            access: value.access.into(),
            attributes: attributes_to_dto(value.attributes),
            capabilities: value.capabilities.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<ResourceDto> for Resource {
    fn from(value: ResourceDto) -> Self {
        Self {
            id: ResourceId(value.id),
            connector_id: ConnectorId(value.connector_id),
            kind: ResourceKind(value.kind),
            display_name: value.display_name,
            owner_id: IdentityId(value.owner_id),
            access: value.access.into(),
            attributes: attributes_from_dto(value.attributes),
            capabilities: value.capabilities.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<Action> for ActionDto {
    fn from(value: Action) -> Self {
        Self {
            target: value.target.0,
            capability_id: value.capability_id.0,
            operation_id: value.operation_id.0,
            arguments: attributes_to_dto(value.arguments),
            requested_by: value.requested_by.0,
        }
    }
}

impl From<ActionDto> for Action {
    fn from(value: ActionDto) -> Self {
        Self {
            target: ResourceId(value.target),
            capability_id: CapabilityId(value.capability_id),
            operation_id: OperationId(value.operation_id),
            arguments: attributes_from_dto(value.arguments),
            requested_by: IdentityId(value.requested_by),
        }
    }
}

impl From<ActionResult> for ActionResultDto {
    fn from(value: ActionResult) -> Self {
        Self {
            output: value.output,
            attributes: attributes_to_dto(value.attributes),
        }
    }
}

impl From<ActionResultDto> for ActionResult {
    fn from(value: ActionResultDto) -> Self {
        Self {
            output: value.output,
            attributes: attributes_from_dto(value.attributes),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resource() -> Resource {
        Resource {
            id: "node-1".into(),
            connector_id: "connector-1".into(),
            kind: "compute-node".into(),
            display_name: "Node One".into(),
            owner_id: "owner-1".into(),
            access: AccessKind::Mine,
            attributes: Attributes::from([("cpu.logical_count".into(), 4_i64.into())]),
            capabilities: vec![Capability {
                id: "command.execute".into(),
                supported_operations: vec!["run".into()],
                attributes: Attributes::new(),
            }],
        }
    }

    fn action() -> Action {
        Action {
            target: "node-1".into(),
            capability_id: "command.execute".into(),
            operation_id: "run".into(),
            arguments: Attributes::from([("program".into(), "printf".into())]),
            requested_by: "owner-1".into(),
        }
    }

    fn round_trip_request(request: RequestEnvelope) -> RequestEnvelope {
        serde_json::from_str(&serde_json::to_string(&request).unwrap()).unwrap()
    }

    fn round_trip_response(response: ResponseEnvelope) -> ResponseEnvelope {
        serde_json::from_str(&serde_json::to_string(&response).unwrap()).unwrap()
    }

    #[test]
    fn request_round_trip_preserves_version_and_payload() {
        let request = RequestEnvelope::new("request-1", AgentRequest::Ping);
        let decoded = round_trip_request(request.clone());
        assert_eq!(decoded, request);
        assert_eq!(decoded.protocol_version, PROTOCOL_VERSION);
    }

    #[test]
    fn response_round_trip_preserves_status() {
        let response = ResponseEnvelope::new(
            "request-2",
            AgentResponse::Status {
                status: AgentStatus {
                    protocol_version: PROTOCOL_VERSION,
                    agent_version: "0.1.0".into(),
                    mode: AgentMode::App,
                    state: AgentState::Ready,
                },
            },
        );
        let decoded = round_trip_response(response.clone());
        assert_eq!(decoded, response);
        assert_eq!(decoded.protocol_version, PROTOCOL_VERSION);
    }

    #[test]
    fn discover_resources_request_preserves_correlation_and_version() {
        let decoded = round_trip_request(RequestEnvelope::new(
            "discover-1",
            AgentRequest::DiscoverResources,
        ));
        assert_eq!(decoded.request_id, "discover-1");
        assert_eq!(decoded.protocol_version, PROTOCOL_VERSION);
        assert_eq!(decoded.request, AgentRequest::DiscoverResources);
    }

    #[test]
    fn get_node_identity_request_preserves_correlation_and_version() {
        let request = RequestEnvelope::new("identity-1", AgentRequest::GetNodeIdentity);
        let decoded = round_trip_request(request.clone());
        assert_eq!(decoded, request);
        assert_eq!(decoded.request_id, "identity-1");
        assert_eq!(decoded.protocol_version, PROTOCOL_VERSION);
    }

    #[test]
    fn node_identity_response_contains_public_fields_only() {
        let response = ResponseEnvelope::new(
            "identity-1",
            AgentResponse::NodeIdentity {
                identity: NodeIdentityDto {
                    node_id: "node:de305d54-75b4-431b-adb2-eb6b9e546014".into(),
                    key_algorithm: "ed25519".into(),
                    public_key: "public-value".into(),
                    public_key_fingerprint: "sha256:fingerprint".into(),
                },
            },
        );
        let json = serde_json::to_string(&response).unwrap();
        let decoded = round_trip_response(response.clone());

        assert_eq!(decoded, response);
        assert_eq!(decoded.request_id, "identity-1");
        assert_eq!(decoded.protocol_version, PROTOCOL_VERSION);
        assert!(!json.contains("private"));
        assert!(!json.contains("secret"));
        assert!(!json.contains("seed"));
    }

    fn enrollment_fixture() -> (
        pros_identity::NodeIdentity,
        pros_enrollment::EnrollmentGrant,
    ) {
        let node = pros_identity::NodeIdentity::generate();
        let authority = pros_enrollment::EnrollmentAuthorityIdentity::generate();
        let grant = authority.create_grant(&node.public_identity()).unwrap();
        (node, grant)
    }

    #[test]
    fn get_enrollment_status_round_trip_preserves_correlation_and_version() {
        let request = RequestEnvelope::new("enrollment-status", AgentRequest::GetEnrollmentStatus);
        let decoded = round_trip_request(request.clone());
        assert_eq!(decoded, request);
        assert_eq!(decoded.request_id, "enrollment-status");
        assert_eq!(decoded.protocol_version, PROTOCOL_VERSION);
    }

    #[test]
    fn enroll_node_and_accepted_response_round_trip_without_secrets() {
        let (node, grant) = enrollment_fixture();
        let record = pros_enrollment::EnrollmentRecord {
            format_version: pros_enrollment::ENROLLMENT_FORMAT_VERSION,
            acceptance: pros_enrollment::EnrollmentAcceptance::create(&grant, &node).unwrap(),
            grant: grant.clone(),
        };
        let request = RequestEnvelope::new("enroll", AgentRequest::EnrollNode { grant });
        let response = ResponseEnvelope::new(
            "enroll",
            AgentResponse::EnrollmentAccepted {
                record: Box::new(record),
            },
        );
        let request_json = serde_json::to_string(&request).unwrap();
        let response_json = serde_json::to_string(&response).unwrap();

        assert_eq!(round_trip_request(request.clone()), request);
        assert_eq!(round_trip_response(response.clone()), response);
        assert_eq!(response.request_id, "enroll");
        for json in [&request_json, &response_json] {
            assert!(!json.contains("private_key"));
            assert!(!json.contains("seed"));
            assert!(!json.contains("secret"));
        }
    }

    #[test]
    fn enrollment_status_responses_round_trip() {
        let unenrolled = ResponseEnvelope::new(
            "status-1",
            AgentResponse::EnrollmentStatus {
                status: EnrollmentStatus::Unenrolled,
            },
        );
        assert_eq!(round_trip_response(unenrolled.clone()), unenrolled);

        let (node, grant) = enrollment_fixture();
        let record = pros_enrollment::EnrollmentRecord {
            format_version: pros_enrollment::ENROLLMENT_FORMAT_VERSION,
            acceptance: pros_enrollment::EnrollmentAcceptance::create(&grant, &node).unwrap(),
            grant,
        };
        let enrolled = ResponseEnvelope::new(
            "status-2",
            AgentResponse::EnrollmentStatus {
                status: EnrollmentStatus::Enrolled {
                    record: Box::new(record),
                },
            },
        );
        assert_eq!(round_trip_response(enrolled.clone()), enrolled);
    }

    #[test]
    fn resources_response_round_trips_generic_resource() {
        let response = ResponseEnvelope::new(
            "discover-1",
            AgentResponse::Resources {
                resources: vec![resource().into()],
            },
        );
        let decoded = round_trip_response(response.clone());
        assert_eq!(decoded, response);
        assert_eq!(decoded.request_id, "discover-1");
    }

    #[test]
    fn execute_action_request_round_trips_core_action() {
        let request = RequestEnvelope::new(
            "execute-1",
            AgentRequest::ExecuteAction {
                action: action().into(),
            },
        );
        let decoded = round_trip_request(request.clone());
        assert_eq!(decoded, request);
        assert_eq!(decoded.request_id, "execute-1");
    }

    #[test]
    fn action_result_response_round_trips() {
        let response = ResponseEnvelope::new(
            "execute-1",
            AgentResponse::ActionResult {
                result: ActionResultDto::from(ActionResult {
                    output: "ok".into(),
                    attributes: Attributes::from([("exit_code".into(), 0_i64.into())]),
                }),
            },
        );
        let decoded = round_trip_response(response.clone());
        assert_eq!(decoded, response);
        assert_eq!(decoded.protocol_version, PROTOCOL_VERSION);
    }

    #[test]
    fn structured_error_has_machine_readable_code_and_message() {
        let response =
            ResponseEnvelope::error("request-3", "invalid_request", "request payload is invalid");
        let decoded = round_trip_response(response);
        assert_eq!(decoded.protocol_version, PROTOCOL_VERSION);
        assert_eq!(decoded.request_id, "request-3");
        assert_eq!(
            decoded.response,
            AgentResponse::Error {
                code: "invalid_request".into(),
                message: "request payload is invalid".into(),
            }
        );
    }

    #[test]
    fn protocol_dtos_convert_without_changing_core_models() {
        let original_resource = resource();
        let decoded_resource = Resource::from(ResourceDto::from(original_resource.clone()));
        assert_eq!(decoded_resource, original_resource);

        let original_action = action();
        let decoded_action = Action::from(ActionDto::from(original_action.clone()));
        assert_eq!(decoded_action, original_action);
    }
}
