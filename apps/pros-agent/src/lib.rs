use pros_connector_local::LocalConnector;
use pros_core::Connector;
use pros_enrollment::{EnrollmentError, FileEnrollmentRecordStore};
use pros_identity::{FileIdentityStore, IdentityError, NodeIdentity, NodePublicIdentity};
use pros_protocol::{
    AgentMode, AgentRequest, AgentResponse, AgentState, AgentStatus, NodeIdentityDto,
    RequestEnvelope, ResponseEnvelope, PROTOCOL_VERSION,
};
use serde_json::Value;
use std::io::{self, BufRead, Write};

const UNKNOWN_REQUEST_ID: &str = "unknown";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitReason {
    Shutdown,
    EndOfInput,
}

pub struct AgentService {
    identity: NodeIdentity,
    enrollment_store: FileEnrollmentRecordStore,
    local: LocalConnector,
}

impl AgentService {
    pub fn new(identity: NodeIdentity, enrollment_store: FileEnrollmentRecordStore) -> Self {
        Self {
            identity,
            enrollment_store,
            local: LocalConnector,
        }
    }

    pub fn from_stores(
        identity_store: &FileIdentityStore,
        enrollment_store: FileEnrollmentRecordStore,
    ) -> Result<Self, AgentInitializationError> {
        let identity = identity_store
            .load_or_create()
            .map_err(AgentInitializationError::Identity)?;
        enrollment_store
            .status(&identity.public_identity())
            .map_err(AgentInitializationError::Enrollment)?;
        Ok(Self::new(identity, enrollment_store))
    }

    pub fn public_identity(&self) -> NodePublicIdentity {
        self.identity.public_identity()
    }

    fn public_identity_dto(&self) -> NodeIdentityDto {
        let identity = self.public_identity();
        NodeIdentityDto {
            node_id: identity.node_id.to_string(),
            key_algorithm: identity.key_algorithm,
            public_key: identity.public_key,
            public_key_fingerprint: identity.public_key_fingerprint,
        }
    }

    fn handle_request(&self, request: RequestEnvelope) -> (ResponseEnvelope, bool) {
        if request.protocol_version != PROTOCOL_VERSION {
            let message = format!(
                "unsupported protocol version {}; expected {}",
                request.protocol_version, PROTOCOL_VERSION
            );
            return (
                ResponseEnvelope::error(
                    request.request_id,
                    "unsupported_protocol_version",
                    message,
                ),
                false,
            );
        }

        let should_shutdown = matches!(request.request, AgentRequest::Shutdown);
        let request_id = request.request_id;
        let response = match request.request {
            AgentRequest::Hello => AgentResponse::Hello { status: status() },
            AgentRequest::Ping => AgentResponse::Pong,
            AgentRequest::GetStatus => AgentResponse::Status { status: status() },
            AgentRequest::GetNodeIdentity => AgentResponse::NodeIdentity {
                identity: self.public_identity_dto(),
            },
            AgentRequest::GetEnrollmentStatus => {
                match self.enrollment_store.status(&self.public_identity()) {
                    Ok(status) => AgentResponse::EnrollmentStatus { status },
                    Err(error) => AgentResponse::Error {
                        code: "enrollment_state_invalid".into(),
                        message: error.to_string(),
                    },
                }
            }
            AgentRequest::EnrollNode { grant } => {
                match self.enrollment_store.enroll(grant, &self.identity) {
                    Ok(record) => AgentResponse::EnrollmentAccepted {
                        record: Box::new(record),
                    },
                    Err(EnrollmentError::EnrollmentConflict) => AgentResponse::Error {
                        code: "enrollment_conflict".into(),
                        message: EnrollmentError::EnrollmentConflict.to_string(),
                    },
                    Err(error) => AgentResponse::Error {
                        code: "enrollment_rejected".into(),
                        message: error.to_string(),
                    },
                }
            }
            AgentRequest::DiscoverResources => match self.local.discover() {
                Ok(resources) => AgentResponse::Resources {
                    resources: resources.into_iter().map(Into::into).collect(),
                },
                Err(error) => AgentResponse::Error {
                    code: "resource_discovery_failed".into(),
                    message: error.to_string(),
                },
            },
            AgentRequest::ExecuteAction { action } => match self.local.execute(&action.into()) {
                Ok(result) => AgentResponse::ActionResult {
                    result: result.into(),
                },
                Err(error) => AgentResponse::Error {
                    code: "action_failed".into(),
                    message: error.to_string(),
                },
            },
            AgentRequest::Shutdown => AgentResponse::Ack,
        };
        (ResponseEnvelope::new(request_id, response), should_shutdown)
    }
}

pub fn status() -> AgentStatus {
    AgentStatus {
        protocol_version: PROTOCOL_VERSION,
        agent_version: env!("CARGO_PKG_VERSION").into(),
        mode: AgentMode::App,
        state: AgentState::Ready,
    }
}

#[derive(Debug)]
pub enum AgentInitializationError {
    Identity(IdentityError),
    Enrollment(EnrollmentError),
}

impl std::fmt::Display for AgentInitializationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Identity(error) => {
                write!(formatter, "node identity initialization failed: {error}")
            }
            Self::Enrollment(error) => {
                write!(formatter, "node enrollment initialization failed: {error}")
            }
        }
    }
}

impl std::error::Error for AgentInitializationError {}

fn request_id_from_invalid_json(line: &str) -> String {
    serde_json::from_str::<Value>(line)
        .ok()
        .and_then(|value| value.get("request_id")?.as_str().map(str::to_owned))
        .unwrap_or_else(|| UNKNOWN_REQUEST_ID.into())
}

fn write_response(writer: &mut impl Write, response: &ResponseEnvelope) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, response)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

pub fn run_with_service<R: BufRead, W: Write>(
    reader: R,
    mut writer: W,
    service: &AgentService,
) -> io::Result<ExitReason> {
    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            write_response(
                &mut writer,
                &ResponseEnvelope::error(
                    UNKNOWN_REQUEST_ID,
                    "invalid_request",
                    "request line must not be empty",
                ),
            )?;
            continue;
        }

        let request = match serde_json::from_str::<RequestEnvelope>(trimmed) {
            Ok(request) => request,
            Err(error) => {
                write_response(
                    &mut writer,
                    &ResponseEnvelope::error(
                        request_id_from_invalid_json(trimmed),
                        "invalid_request",
                        error.to_string(),
                    ),
                )?;
                continue;
            }
        };

        let (response, should_shutdown) = service.handle_request(request);
        write_response(&mut writer, &response)?;
        if should_shutdown {
            return Ok(ExitReason::Shutdown);
        }
    }
    Ok(ExitReason::EndOfInput)
}

#[derive(Debug)]
pub enum AgentRunError {
    Initialization(AgentInitializationError),
    Io(io::Error),
}

impl std::fmt::Display for AgentRunError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Initialization(error) => error.fmt(formatter),
            Self::Io(error) => write!(formatter, "agent I/O failed: {error}"),
        }
    }
}

impl std::error::Error for AgentRunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Initialization(error) => Some(error),
            Self::Io(error) => Some(error),
        }
    }
}

pub fn run_stdio() -> Result<ExitReason, AgentRunError> {
    let identity_store = FileIdentityStore::at_default_path().map_err(|error| {
        AgentRunError::Initialization(AgentInitializationError::Identity(error))
    })?;
    let enrollment_store = FileEnrollmentRecordStore::at_default_path().map_err(|error| {
        AgentRunError::Initialization(AgentInitializationError::Enrollment(error))
    })?;
    let service = AgentService::from_stores(&identity_store, enrollment_store)
        .map_err(AgentRunError::Initialization)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    run_with_service(stdin.lock(), stdout.lock(), &service).map_err(AgentRunError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pros_core::{Action, Attributes};
    use pros_enrollment::{
        EnrollmentAuthorityIdentity, EnrollmentStatus, FileEnrollmentRecordStore,
    };
    use pros_protocol::{ActionDto, AgentResponse};
    use std::fs;
    use std::io::Cursor;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIRECTORY_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let suffix = TEST_DIRECTORY_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "pros-agent-identity-test-{}-{suffix}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn identity_path(&self) -> PathBuf {
            self.0.join("node-identity.json")
        }

        fn enrollment_path(&self) -> PathBuf {
            self.0.join("enrollment-record.json")
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn line(request_id: &str, request: AgentRequest) -> String {
        format!(
            "{}\n",
            serde_json::to_string(&RequestEnvelope::new(request_id, request)).unwrap()
        )
    }

    fn service(directory: &TestDirectory) -> AgentService {
        AgentService::from_stores(
            &FileIdentityStore::new(directory.identity_path()),
            FileEnrollmentRecordStore::new(directory.enrollment_path()),
        )
        .unwrap()
    }

    fn response(service: &AgentService, request: AgentRequest) -> AgentResponse {
        service
            .handle_request(RequestEnvelope::new("test", request))
            .0
            .response
    }

    fn run_messages(input: String) -> (ExitReason, Vec<ResponseEnvelope>) {
        let directory = TestDirectory::new();
        let service = AgentService::from_stores(
            &FileIdentityStore::new(directory.identity_path()),
            FileEnrollmentRecordStore::new(directory.enrollment_path()),
        )
        .unwrap();
        let mut output = Vec::new();
        let reason = run_with_service(Cursor::new(input), &mut output, &service).unwrap();
        let responses = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (reason, responses)
    }

    fn write_malformed_identity(path: &Path) {
        fs::write(path, b"malformed identity").unwrap();
    }

    fn discovered_resource() -> pros_core::Resource {
        let (_, responses) = run_messages(line("discover", AgentRequest::DiscoverResources));
        let AgentResponse::Resources { resources } = responses[0].response.clone() else {
            panic!("expected Resources response");
        };
        resources.into_iter().next().unwrap().into()
    }

    #[test]
    fn hello_returns_ready_app_status() {
        let (_, responses) = run_messages(line("hello", AgentRequest::Hello));
        let AgentResponse::Hello { status } = &responses[0].response else {
            panic!("expected Hello response");
        };
        assert_eq!(status.protocol_version, PROTOCOL_VERSION);
        assert_eq!(status.mode, AgentMode::App);
        assert_eq!(status.state, AgentState::Ready);
    }

    #[test]
    fn ping_returns_pong() {
        let (_, responses) = run_messages(line("ping", AgentRequest::Ping));
        assert_eq!(responses[0].response, AgentResponse::Pong);
    }

    #[test]
    fn get_status_reports_ready_app_mode() {
        let (_, responses) = run_messages(line("status", AgentRequest::GetStatus));
        let AgentResponse::Status { status } = &responses[0].response else {
            panic!("expected Status response");
        };
        assert_eq!(status.mode, AgentMode::App);
        assert_eq!(status.state, AgentState::Ready);
    }

    #[test]
    fn get_node_identity_returns_public_identity_only() {
        let (_, responses) = run_messages(line("identity", AgentRequest::GetNodeIdentity));
        let AgentResponse::NodeIdentity { identity } = &responses[0].response else {
            panic!("expected NodeIdentity response");
        };
        let json = serde_json::to_string(&responses[0]).unwrap();
        assert!(identity.node_id.starts_with("node:"));
        assert_eq!(identity.key_algorithm, "ed25519");
        assert!(!identity.public_key.is_empty());
        assert!(!json.contains("private"));
        assert!(!json.contains("secret"));
        assert!(!json.contains("seed"));
    }

    #[test]
    fn fresh_agent_reports_unenrolled() {
        let directory = TestDirectory::new();
        assert_eq!(
            response(&service(&directory), AgentRequest::GetEnrollmentStatus),
            AgentResponse::EnrollmentStatus {
                status: EnrollmentStatus::Unenrolled
            }
        );
    }

    #[test]
    fn valid_enrollment_persists_and_same_authority_is_idempotent() {
        let directory = TestDirectory::new();
        let first_service = service(&directory);
        let authority = EnrollmentAuthorityIdentity::generate();
        let grant = authority
            .create_grant(&first_service.public_identity())
            .unwrap();
        let AgentResponse::EnrollmentAccepted { record: first } = response(
            &first_service,
            AgentRequest::EnrollNode {
                grant: grant.clone(),
            },
        ) else {
            panic!("expected enrollment acceptance");
        };
        first
            .validate(&first_service.public_identity())
            .expect("Node acceptance must verify");

        let second_service = service(&directory);
        let AgentResponse::EnrollmentStatus {
            status: EnrollmentStatus::Enrolled { record: loaded },
        } = response(&second_service, AgentRequest::GetEnrollmentStatus)
        else {
            panic!("expected persisted enrollment");
        };
        assert_eq!(*first, *loaded);

        let fresh_grant = authority
            .create_grant(&second_service.public_identity())
            .unwrap();
        let AgentResponse::EnrollmentAccepted { record: repeated } = response(
            &second_service,
            AgentRequest::EnrollNode { grant: fresh_grant },
        ) else {
            panic!("expected idempotent acceptance");
        };
        assert_eq!(*first, *repeated);
    }

    #[test]
    fn invalid_wrong_node_and_conflicting_grants_are_rejected() {
        let directory = TestDirectory::new();
        let service = service(&directory);
        let authority = EnrollmentAuthorityIdentity::generate();

        let mut invalid = authority.create_grant(&service.public_identity()).unwrap();
        let replacement = if invalid.authority_signature.starts_with('A') {
            "B"
        } else {
            "A"
        };
        invalid.authority_signature.replace_range(..1, replacement);
        assert!(matches!(
            response(&service, AgentRequest::EnrollNode { grant: invalid }),
            AgentResponse::Error { ref code, .. } if code == "enrollment_rejected"
        ));

        let other_node = NodeIdentity::generate();
        let wrong_node = authority
            .create_grant(&other_node.public_identity())
            .unwrap();
        assert!(matches!(
            response(&service, AgentRequest::EnrollNode { grant: wrong_node }),
            AgentResponse::Error { ref code, .. } if code == "enrollment_rejected"
        ));

        let valid = authority.create_grant(&service.public_identity()).unwrap();
        assert!(matches!(
            response(&service, AgentRequest::EnrollNode { grant: valid }),
            AgentResponse::EnrollmentAccepted { .. }
        ));
        let conflicting = EnrollmentAuthorityIdentity::generate()
            .create_grant(&service.public_identity())
            .unwrap();
        assert!(matches!(
            response(
                &service,
                AgentRequest::EnrollNode { grant: conflicting }
            ),
            AgentResponse::Error { ref code, .. } if code == "enrollment_conflict"
        ));
    }

    #[test]
    fn corrupt_enrollment_record_prevents_agent_startup() {
        let directory = TestDirectory::new();
        FileIdentityStore::new(directory.identity_path())
            .load_or_create()
            .unwrap();
        fs::write(directory.enrollment_path(), b"corrupt record").unwrap();
        let result = AgentService::from_stores(
            &FileIdentityStore::new(directory.identity_path()),
            FileEnrollmentRecordStore::new(directory.enrollment_path()),
        );
        assert!(matches!(
            result,
            Err(AgentInitializationError::Enrollment(
                EnrollmentError::MalformedFile { .. }
            ))
        ));
    }

    #[test]
    fn startup_creates_then_reloads_the_same_identity() {
        let directory = TestDirectory::new();
        let store = FileIdentityStore::new(directory.identity_path());
        let first = AgentService::from_stores(
            &store,
            FileEnrollmentRecordStore::new(directory.enrollment_path()),
        )
        .unwrap()
        .public_identity();
        let second = AgentService::from_stores(
            &store,
            FileEnrollmentRecordStore::new(directory.enrollment_path()),
        )
        .unwrap()
        .public_identity();
        assert_eq!(first, second);
    }

    #[test]
    fn malformed_identity_prevents_agent_service_startup() {
        let directory = TestDirectory::new();
        let path = directory.identity_path();
        write_malformed_identity(&path);
        let result = AgentService::from_stores(
            &FileIdentityStore::new(path),
            FileEnrollmentRecordStore::new(directory.enrollment_path()),
        );
        assert!(matches!(
            result,
            Err(AgentInitializationError::Identity(
                IdentityError::MalformedFile { .. }
            ))
        ));
    }

    #[test]
    fn discover_resources_returns_generic_local_connector_data() {
        let resource = discovered_resource();
        assert_eq!(resource.connector_id.0, "local");
        assert_eq!(resource.kind.0, "compute-node");
        assert!(resource.attributes.contains_key("os.name"));
        assert!(resource
            .capabilities
            .iter()
            .any(|capability| capability.id.0 == "command.execute"));
    }

    #[test]
    fn execute_action_routes_through_local_connector() {
        let resource = discovered_resource();
        let (program, arguments) = if cfg!(windows) {
            ("cmd.exe", vec!["/C", "echo", "agent-protocol-test"])
        } else {
            ("printf", vec!["agent-protocol-test"])
        };
        let mut action_arguments = Attributes::from([("program".into(), program.into())]);
        for (index, argument) in arguments.into_iter().enumerate() {
            action_arguments.insert(format!("argument.{index}"), argument.into());
        }
        let action = Action {
            target: resource.id,
            capability_id: "command.execute".into(),
            operation_id: "run".into(),
            arguments: action_arguments,
            requested_by: resource.owner_id,
        };
        let (_, responses) = run_messages(line(
            "execute",
            AgentRequest::ExecuteAction {
                action: ActionDto::from(action),
            },
        ));
        let AgentResponse::ActionResult { result } = &responses[0].response else {
            panic!("expected ActionResult response");
        };
        assert!(result.output.contains("agent-protocol-test"));
    }

    #[test]
    fn unsupported_action_returns_structured_failure() {
        let resource = discovered_resource();
        let action = Action {
            target: resource.id,
            capability_id: "unsupported.capability".into(),
            operation_id: "run".into(),
            arguments: Attributes::new(),
            requested_by: resource.owner_id,
        };
        let (_, responses) = run_messages(line(
            "unsupported",
            AgentRequest::ExecuteAction {
                action: action.into(),
            },
        ));
        assert!(matches!(
            &responses[0].response,
            AgentResponse::Error { code, .. } if code == "action_failed"
        ));
    }

    #[test]
    fn shutdown_is_acknowledged_before_clean_exit() {
        let (reason, responses) = run_messages(line("shutdown", AgentRequest::Shutdown));
        assert_eq!(reason, ExitReason::Shutdown);
        assert_eq!(responses[0].response, AgentResponse::Ack);
    }

    #[test]
    fn stdin_eof_causes_clean_exit() {
        let (reason, responses) = run_messages(String::new());
        assert_eq!(reason, ExitReason::EndOfInput);
        assert!(responses.is_empty());
    }

    #[test]
    fn malformed_input_returns_error_and_agent_continues() {
        let input = format!("not-json\n{}", line("shutdown", AgentRequest::Shutdown));
        let (reason, responses) = run_messages(input);
        assert_eq!(reason, ExitReason::Shutdown);
        assert!(matches!(responses[0].response, AgentResponse::Error { .. }));
        assert_eq!(responses[1].response, AgentResponse::Ack);
    }
}
