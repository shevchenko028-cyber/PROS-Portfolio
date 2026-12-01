use pros_enrollment::{
    EnrollmentAuthorityIdentity, EnrollmentError, EnrollmentRecord, EnrollmentStatus,
    EnrollmentSummary, FileEnrollmentAuthorityStore,
};
use pros_identity::{NodeId, NodePublicIdentity};
use pros_protocol::{
    AgentRequest, AgentResponse, AgentStatus, NodeIdentityDto, RequestEnvelope, ResponseEnvelope,
    PROTOCOL_VERSION,
};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
#[cfg(not(test))]
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc as std_mpsc,
    },
    time::Duration,
};
#[cfg(not(test))]
use tauri::AppHandle;
#[cfg(not(test))]
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
#[cfg(not(test))]
use tauri_plugin_shell::ShellExt;
#[cfg(not(test))]
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
#[cfg(not(test))]
use tokio::time::timeout;

#[cfg(not(test))]
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(not(test))]
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(not(test))]
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(not(test))]
const CLIENT_REQUEST_TIMEOUT: Duration = Duration::from_secs(35);

pub trait AgentClient: Send + Sync {
    fn request(&self, request: AgentRequest) -> Result<AgentResponse, String>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentManagerState {
    NotStarted,
    Starting,
    Ready {
        status: AgentStatus,
        node_identity: NodeIdentityDto,
        enrollment: Box<EnrollmentSummary>,
    },
    Unavailable(String),
    Stopping,
    Stopped,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AgentManagerError {
    AlreadyStarted,
    Protocol(String),
}

impl std::fmt::Display for AgentManagerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyStarted => {
                write!(formatter, "pros-agent is already owned by this desktop")
            }
            Self::Protocol(message) => write!(formatter, "agent protocol error: {message}"),
        }
    }
}

impl std::error::Error for AgentManagerError {}

#[cfg(not(test))]
enum AgentControl {
    Request {
        request_id: String,
        request: AgentRequest,
        reply: std_mpsc::SyncSender<Result<AgentResponse, String>>,
    },
    Shutdown {
        app: AppHandle,
        exit_code: i32,
    },
}

pub struct AgentManager {
    state: Arc<Mutex<AgentManagerState>>,
    authority: Arc<EnrollmentAuthorityIdentity>,
    #[cfg(not(test))]
    control: Mutex<Option<UnboundedSender<AgentControl>>>,
    #[cfg(not(test))]
    next_request_id: AtomicU64,
}

impl AgentManager {
    pub fn new() -> Result<Self, EnrollmentError> {
        let store = FileEnrollmentAuthorityStore::at_default_path()?;
        store.load_or_create().map(Self::with_authority)
    }

    fn with_authority(authority: EnrollmentAuthorityIdentity) -> Self {
        Self {
            state: Arc::new(Mutex::new(AgentManagerState::NotStarted)),
            authority: Arc::new(authority),
            #[cfg(not(test))]
            control: Mutex::new(None),
            #[cfg(not(test))]
            next_request_id: AtomicU64::new(1),
        }
    }

    #[cfg(test)]
    pub fn state(&self) -> AgentManagerState {
        self.state
            .lock()
            .expect("agent state lock poisoned")
            .clone()
    }

    fn begin_start(&self) -> Result<(), AgentManagerError> {
        let mut state = self.state.lock().expect("agent state lock poisoned");
        if !matches!(*state, AgentManagerState::NotStarted) {
            return Err(AgentManagerError::AlreadyStarted);
        }
        *state = AgentManagerState::Starting;
        Ok(())
    }

    #[cfg(not(test))]
    pub fn start(&self, app: AppHandle) -> Result<(), AgentManagerError> {
        self.begin_start()?;
        let (control, control_rx) = mpsc::unbounded_channel();
        *self.control.lock().expect("agent control lock poisoned") = Some(control);
        let state = self.state.clone();
        let authority = self.authority.clone();
        tauri::async_runtime::spawn(async move {
            if let Err(error) = run_agent(app, state.clone(), authority, control_rx).await {
                eprintln!("pros-agent unavailable: {error}");
                *state.lock().expect("agent state lock poisoned") =
                    AgentManagerState::Unavailable(error);
            }
        });
        Ok(())
    }

    #[cfg(not(test))]
    fn send_request(&self, request: AgentRequest) -> Result<AgentResponse, String> {
        let state = self.state.lock().expect("agent state lock poisoned");
        if !matches!(
            &*state,
            AgentManagerState::Starting | AgentManagerState::Ready { .. }
        ) {
            return Err(match &*state {
                AgentManagerState::Unavailable(message) => {
                    format!("pros-agent is unavailable: {message}")
                }
                other => format!("pros-agent cannot accept requests while {other:?}"),
            });
        }
        drop(state);

        let request_id = format!(
            "desktop-agent-{}",
            self.next_request_id.fetch_add(1, Ordering::Relaxed)
        );
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        let sent = self
            .control
            .lock()
            .expect("agent control lock poisoned")
            .as_ref()
            .ok_or_else(|| "pros-agent control channel is unavailable".to_owned())?
            .send(AgentControl::Request {
                request_id,
                request,
                reply: reply_tx,
            });
        sent.map_err(|_| "pros-agent control channel is closed".to_owned())?;
        reply_rx
            .recv_timeout(CLIENT_REQUEST_TIMEOUT)
            .map_err(|error| format!("pros-agent request did not complete: {error}"))?
    }

    #[cfg(not(test))]
    pub fn request_shutdown(&self, app: AppHandle, exit_code: i32) -> bool {
        let mut state = self.state.lock().expect("agent state lock poisoned");
        match &*state {
            AgentManagerState::Ready { .. } => {
                *state = AgentManagerState::Stopping;
            }
            AgentManagerState::Stopping => return true,
            AgentManagerState::NotStarted
            | AgentManagerState::Starting
            | AgentManagerState::Unavailable(_)
            | AgentManagerState::Stopped => return false,
        }
        drop(state);

        let sent = self
            .control
            .lock()
            .expect("agent control lock poisoned")
            .as_ref()
            .is_some_and(|control| {
                control
                    .send(AgentControl::Shutdown { app, exit_code })
                    .is_ok()
            });
        if !sent {
            *self.state.lock().expect("agent state lock poisoned") = AgentManagerState::Stopped;
        }
        sent
    }

    #[cfg(test)]
    fn mark_unavailable(&self, message: impl Into<String>) {
        *self.state.lock().expect("agent state lock poisoned") =
            AgentManagerState::Unavailable(message.into());
    }
}

#[cfg(not(test))]
impl AgentClient for AgentManager {
    fn request(&self, request: AgentRequest) -> Result<AgentResponse, String> {
        self.send_request(request)
    }
}

#[cfg(not(test))]
fn protocol_request(request_id: &str, request: AgentRequest) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec(&RequestEnvelope::new(request_id, request))
        .map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(not(test))]
async fn next_response(
    events: &mut tauri::async_runtime::Receiver<CommandEvent>,
) -> Result<ResponseEnvelope, String> {
    loop {
        match events.recv().await {
            Some(CommandEvent::Stdout(bytes)) => {
                return serde_json::from_slice(&bytes)
                    .map_err(|error| format!("invalid agent response: {error}"));
            }
            Some(CommandEvent::Stderr(bytes)) => {
                eprintln!("pros-agent: {}", String::from_utf8_lossy(&bytes));
            }
            Some(CommandEvent::Error(message)) => return Err(message),
            Some(CommandEvent::Terminated(payload)) => {
                return Err(format!(
                    "agent exited before responding (code {:?}, signal {:?})",
                    payload.code, payload.signal
                ));
            }
            Some(_) => {}
            None => return Err("agent event channel closed".into()),
        }
    }
}

#[cfg(not(test))]
async fn exchange(
    child: &mut CommandChild,
    events: &mut tauri::async_runtime::Receiver<CommandEvent>,
    request_id: &str,
    request: AgentRequest,
    duration: Duration,
) -> Result<ResponseEnvelope, String> {
    child
        .write(&protocol_request(request_id, request)?)
        .map_err(|error| error.to_string())?;
    let response = timeout(duration, next_response(events))
        .await
        .map_err(|_| format!("agent response timed out after {}ms", duration.as_millis()))??;
    validate_response(request_id, response)
}

fn validate_response(
    request_id: &str,
    response: ResponseEnvelope,
) -> Result<ResponseEnvelope, String> {
    if response.request_id != request_id {
        return Err(format!(
            "response request_id mismatch: expected {request_id}, received {}",
            response.request_id
        ));
    }
    if response.protocol_version != PROTOCOL_VERSION {
        return Err(format!(
            "incompatible protocol version {}; expected {}",
            response.protocol_version, PROTOCOL_VERSION
        ));
    }
    Ok(response)
}

fn validate_hello(response: &ResponseEnvelope) -> Result<AgentStatus, AgentManagerError> {
    if response.protocol_version != PROTOCOL_VERSION {
        return Err(AgentManagerError::Protocol(format!(
            "incompatible protocol version {}; expected {}",
            response.protocol_version, PROTOCOL_VERSION
        )));
    }
    match &response.response {
        AgentResponse::Hello { status } if status.protocol_version == PROTOCOL_VERSION => {
            Ok(status.clone())
        }
        AgentResponse::Hello { status } => Err(AgentManagerError::Protocol(format!(
            "incompatible status protocol version {}; expected {}",
            status.protocol_version, PROTOCOL_VERSION
        ))),
        AgentResponse::Error { code, message } => Err(AgentManagerError::Protocol(format!(
            "agent returned {code}: {message}"
        ))),
        response => Err(AgentManagerError::Protocol(format!(
            "expected hello response, received {response:?}"
        ))),
    }
}

fn validate_pong(response: &ResponseEnvelope) -> Result<(), AgentManagerError> {
    if response.protocol_version != PROTOCOL_VERSION {
        return Err(AgentManagerError::Protocol(format!(
            "incompatible protocol version {}; expected {}",
            response.protocol_version, PROTOCOL_VERSION
        )));
    }
    match &response.response {
        AgentResponse::Pong => Ok(()),
        response => Err(AgentManagerError::Protocol(format!(
            "expected pong response, received {response:?}"
        ))),
    }
}

fn validate_node_identity(
    response: &ResponseEnvelope,
) -> Result<NodeIdentityDto, AgentManagerError> {
    if response.protocol_version != PROTOCOL_VERSION {
        return Err(AgentManagerError::Protocol(format!(
            "incompatible protocol version {}; expected {}",
            response.protocol_version, PROTOCOL_VERSION
        )));
    }
    match &response.response {
        AgentResponse::NodeIdentity { identity } => {
            node_public_identity(identity).map_err(AgentManagerError::Protocol)?;
            Ok(identity.clone())
        }
        AgentResponse::Error { code, message } => Err(AgentManagerError::Protocol(format!(
            "agent returned {code}: {message}"
        ))),
        response => Err(AgentManagerError::Protocol(format!(
            "expected node identity response, received {response:?}"
        ))),
    }
}

fn node_public_identity(identity: &NodeIdentityDto) -> Result<NodePublicIdentity, String> {
    let node_id = NodeId::from_str(&identity.node_id)
        .map_err(|error| format!("agent returned invalid NodeId: {error}"))?;
    NodePublicIdentity::try_new(
        node_id,
        identity.key_algorithm.clone(),
        identity.public_key.clone(),
        identity.public_key_fingerprint.clone(),
    )
    .map_err(|error| format!("agent returned invalid public node identity metadata: {error}"))
}

fn validate_enrollment_record(
    authority: &EnrollmentAuthorityIdentity,
    node: &NodePublicIdentity,
    record: EnrollmentRecord,
) -> Result<EnrollmentSummary, String> {
    record
        .validate(node)
        .map_err(|error| format!("Agent enrollment receipt is invalid: {error}"))?;
    record
        .grant
        .verify_from(&authority.public_identity(), node)
        .map_err(|error| {
            format!("Agent enrollment trust does not match local authority: {error}")
        })?;
    Ok(record.summary())
}

fn set_ready_state(
    state: &Arc<Mutex<AgentManagerState>>,
    status: AgentStatus,
    node_identity: NodeIdentityDto,
    enrollment: EnrollmentSummary,
) {
    *state.lock().expect("agent state lock poisoned") = AgentManagerState::Ready {
        status,
        node_identity,
        enrollment: Box::new(enrollment),
    };
}

#[cfg(not(test))]
async fn wait_for_termination(
    events: &mut tauri::async_runtime::Receiver<CommandEvent>,
) -> Result<(), String> {
    loop {
        match events.recv().await {
            Some(CommandEvent::Terminated(payload)) if payload.code == Some(0) => return Ok(()),
            Some(CommandEvent::Terminated(payload)) => {
                return Err(format!("agent exited with code {:?}", payload.code));
            }
            Some(CommandEvent::Stderr(bytes)) => {
                eprintln!("pros-agent: {}", String::from_utf8_lossy(&bytes));
            }
            Some(CommandEvent::Error(message)) => return Err(message),
            Some(_) => {}
            None => return Err("agent event channel closed".into()),
        }
    }
}

#[cfg(not(test))]
async fn shutdown_child(
    mut child: CommandChild,
    events: &mut tauri::async_runtime::Receiver<CommandEvent>,
) {
    let graceful = async {
        let response = exchange(
            &mut child,
            events,
            "desktop-shutdown",
            AgentRequest::Shutdown,
            SHUTDOWN_TIMEOUT,
        )
        .await?;
        if !matches!(response.response, AgentResponse::Ack) {
            return Err(format!(
                "expected shutdown acknowledgement, received {:?}",
                response.response
            ));
        }
        timeout(SHUTDOWN_TIMEOUT, wait_for_termination(events))
            .await
            .map_err(|_| "agent exit timed out".to_owned())??;
        Ok::<(), String>(())
    }
    .await;

    if let Err(error) = graceful {
        eprintln!("pros-agent graceful shutdown failed: {error}; forcing cleanup");
        if let Err(kill_error) = child.kill() {
            eprintln!("pros-agent forced cleanup failed: {kill_error}");
        }
    }
}

#[cfg(not(test))]
async fn run_agent(
    app: AppHandle,
    state: Arc<Mutex<AgentManagerState>>,
    authority: Arc<EnrollmentAuthorityIdentity>,
    mut control: UnboundedReceiver<AgentControl>,
) -> Result<(), String> {
    let sidecar = app
        .shell()
        .sidecar("pros-agent")
        .map_err(|error| error.to_string())?;
    let (mut events, mut child) = sidecar.spawn().map_err(|error| error.to_string())?;

    let startup = async {
        let hello = exchange(
            &mut child,
            &mut events,
            "desktop-hello",
            AgentRequest::Hello,
            HANDSHAKE_TIMEOUT,
        )
        .await?;
        let status = validate_hello(&hello).map_err(|error| error.to_string())?;
        let pong = exchange(
            &mut child,
            &mut events,
            "desktop-ping",
            AgentRequest::Ping,
            HANDSHAKE_TIMEOUT,
        )
        .await?;
        validate_pong(&pong).map_err(|error| error.to_string())?;
        let identity = exchange(
            &mut child,
            &mut events,
            "desktop-node-identity",
            AgentRequest::GetNodeIdentity,
            HANDSHAKE_TIMEOUT,
        )
        .await?;
        let node_identity = validate_node_identity(&identity).map_err(|error| error.to_string())?;
        let node_public = node_public_identity(&node_identity)?;
        let enrollment_status = exchange(
            &mut child,
            &mut events,
            "desktop-enrollment-status",
            AgentRequest::GetEnrollmentStatus,
            HANDSHAKE_TIMEOUT,
        )
        .await?;
        let enrollment = match enrollment_status.response {
            AgentResponse::EnrollmentStatus {
                status: EnrollmentStatus::Unenrolled,
            } => {
                let grant = authority
                    .create_grant(&node_public)
                    .map_err(|error| error.to_string())?;
                let accepted = exchange(
                    &mut child,
                    &mut events,
                    "desktop-enroll-node",
                    AgentRequest::EnrollNode { grant },
                    HANDSHAKE_TIMEOUT,
                )
                .await?;
                match accepted.response {
                    AgentResponse::EnrollmentAccepted { record } => {
                        validate_enrollment_record(&authority, &node_public, *record)?
                    }
                    AgentResponse::Error { code, message } => {
                        return Err(format!("Agent enrollment failed ({code}): {message}"));
                    }
                    response => {
                        return Err(format!(
                            "expected enrollment acceptance, received {response:?}"
                        ));
                    }
                }
            }
            AgentResponse::EnrollmentStatus {
                status: EnrollmentStatus::Enrolled { record },
            } => validate_enrollment_record(&authority, &node_public, *record)?,
            AgentResponse::Error { code, message } => {
                return Err(format!("Agent enrollment state failed ({code}): {message}"));
            }
            response => {
                return Err(format!(
                    "expected enrollment status response, received {response:?}"
                ));
            }
        };
        Ok::<(AgentStatus, NodeIdentityDto, EnrollmentSummary), String>((
            status,
            node_identity,
            enrollment,
        ))
    }
    .await;

    let (status, node_identity, enrollment) = match startup {
        Ok(startup) => startup,
        Err(error) => {
            if let Err(kill_error) = child.kill() {
                eprintln!("failed to clean up pros-agent after startup error: {kill_error}");
            }
            return Err(error);
        }
    };
    eprintln!(
        "Agent ready: version {}, protocol {}, mode {:?}, node {}, fingerprint {}, enrollment enrolled, space {}, authority {}, enrollment {}",
        status.agent_version,
        status.protocol_version,
        status.mode,
        node_identity.node_id,
        node_identity.public_key_fingerprint,
        enrollment.resource_space_id,
        enrollment.authority_id,
        enrollment.enrollment_id,
    );
    set_ready_state(&state, status, node_identity, enrollment);

    loop {
        tokio::select! {
            command = control.recv() => {
                match command {
                    Some(AgentControl::Request { request_id, request, reply }) => {
                        match exchange(
                            &mut child,
                            &mut events,
                            &request_id,
                            request,
                            REQUEST_TIMEOUT,
                        )
                        .await
                        {
                            Ok(response) => {
                                let _ = reply.send(Ok(response.response));
                            }
                            Err(error) => {
                                let _ = reply.send(Err(error.clone()));
                                if let Err(kill_error) = child.kill() {
                                    eprintln!("failed to clean up pros-agent after request error: {kill_error}");
                                }
                                return Err(error);
                            }
                        }
                    }
                    Some(AgentControl::Shutdown { app, exit_code }) => {
                        shutdown_child(child, &mut events).await;
                        *state.lock().expect("agent state lock poisoned") = AgentManagerState::Stopped;
                        app.exit(exit_code);
                        return Ok(());
                    }
                    None => {
                        if let Err(error) = child.kill() {
                            eprintln!("pros-agent cleanup after control disconnect failed: {error}");
                        }
                        *state.lock().expect("agent state lock poisoned") = AgentManagerState::Stopped;
                        return Ok(());
                    }
                }
            }
            event = events.recv() => {
                match event {
                    Some(CommandEvent::Stderr(bytes)) => {
                        eprintln!("pros-agent: {}", String::from_utf8_lossy(&bytes));
                    }
                    Some(CommandEvent::Terminated(payload)) => {
                        return Err(format!("agent exited unexpectedly with code {:?}", payload.code));
                    }
                    Some(CommandEvent::Error(message)) => return Err(message),
                    Some(CommandEvent::Stdout(bytes)) => {
                        eprintln!("pros-agent sent an unsolicited protocol message: {}", String::from_utf8_lossy(&bytes));
                    }
                    Some(_) => {}
                    None => return Err("agent event channel closed".into()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pros_enrollment::{EnrollmentAcceptance, ENROLLMENT_FORMAT_VERSION};
    use pros_identity::NodeIdentity;
    use pros_protocol::{AgentMode, AgentState};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn ready_status() -> AgentStatus {
        AgentStatus {
            protocol_version: PROTOCOL_VERSION,
            agent_version: "0.1.0".into(),
            mode: AgentMode::App,
            state: AgentState::Ready,
        }
    }

    fn public_identity() -> NodeIdentityDto {
        let identity = NodeIdentity::generate().public_identity();
        NodeIdentityDto {
            node_id: identity.node_id.to_string(),
            key_algorithm: identity.key_algorithm,
            public_key: identity.public_key,
            public_key_fingerprint: identity.public_key_fingerprint,
        }
    }

    fn enrollment_summary(identity: &NodeIdentityDto) -> EnrollmentSummary {
        let authority = EnrollmentAuthorityIdentity::generate();
        let grant = authority
            .create_grant(&node_public_identity(identity).unwrap())
            .unwrap();
        EnrollmentSummary {
            enrollment_id: grant.enrollment_id,
            resource_space_id: grant.resource_space_id,
            authority_id: grant.authority_id,
            authority_public_key_fingerprint: grant.authority_public_key_fingerprint,
            node_id: grant.node_id,
            node_public_key_fingerprint: grant.node_public_key_fingerprint,
        }
    }

    fn manager() -> AgentManager {
        AgentManager::with_authority(EnrollmentAuthorityIdentity::generate())
    }

    #[test]
    fn protocol_handshake_accepts_compatible_hello_and_pong() {
        let status = ready_status();
        let hello = ResponseEnvelope::new(
            "desktop-hello",
            AgentResponse::Hello {
                status: status.clone(),
            },
        );
        let pong = ResponseEnvelope::new("desktop-ping", AgentResponse::Pong);

        assert_eq!(validate_hello(&hello).unwrap(), status);
        assert_eq!(validate_pong(&pong), Ok(()));
    }

    #[test]
    fn incompatible_protocol_version_is_rejected() {
        let mut hello = ResponseEnvelope::new(
            "desktop-hello",
            AgentResponse::Hello {
                status: ready_status(),
            },
        );
        hello.protocol_version = PROTOCOL_VERSION + 1;

        assert!(matches!(
            validate_hello(&hello),
            Err(AgentManagerError::Protocol(message)) if message.contains("incompatible")
        ));
    }

    #[test]
    fn startup_accepts_and_retains_public_node_identity() {
        let identity = public_identity();
        let response = ResponseEnvelope::new(
            "desktop-node-identity",
            AgentResponse::NodeIdentity {
                identity: identity.clone(),
            },
        );
        let validated = validate_node_identity(&response).unwrap();
        let enrollment = enrollment_summary(&identity);
        let manager = manager();
        manager.begin_start().unwrap();
        set_ready_state(
            &manager.state,
            ready_status(),
            validated,
            enrollment.clone(),
        );

        assert_eq!(
            manager.state(),
            AgentManagerState::Ready {
                status: ready_status(),
                node_identity: identity,
                enrollment: Box::new(enrollment),
            }
        );
    }

    #[test]
    fn invalid_public_node_identity_is_rejected() {
        let mut identity = public_identity();
        identity.public_key.clear();
        let response = ResponseEnvelope::new(
            "desktop-node-identity",
            AgentResponse::NodeIdentity { identity },
        );

        assert!(matches!(
            validate_node_identity(&response),
            Err(AgentManagerError::Protocol(message)) if message.contains("invalid public")
        ));
    }

    #[test]
    fn response_correlation_and_protocol_version_are_strict() {
        let wrong_id = ResponseEnvelope::new("another-request", AgentResponse::Pong);
        assert!(validate_response("expected-request", wrong_id)
            .unwrap_err()
            .contains("request_id mismatch"));

        let mut wrong_version = ResponseEnvelope::new("expected-request", AgentResponse::Pong);
        wrong_version.protocol_version = PROTOCOL_VERSION + 1;
        assert!(validate_response("expected-request", wrong_version)
            .unwrap_err()
            .contains("incompatible protocol version"));
    }

    #[test]
    fn duplicate_start_is_prevented() {
        let manager = manager();
        assert_eq!(manager.begin_start(), Ok(()));
        assert_eq!(
            manager.begin_start(),
            Err(AgentManagerError::AlreadyStarted)
        );
    }

    #[test]
    fn failed_startup_is_unavailable_not_ready() {
        let manager = manager();
        manager.begin_start().unwrap();
        manager.mark_unavailable("node identity initialization failed");

        assert_eq!(
            manager.state(),
            AgentManagerState::Unavailable("node identity initialization failed".into())
        );
    }

    #[test]
    fn local_authority_store_survives_restart() {
        let suffix = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "pros-desktop-authority-test-{}-{suffix}",
            std::process::id()
        ));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("authority.json");
        let first = FileEnrollmentAuthorityStore::new(&path)
            .load_or_create()
            .unwrap()
            .public_identity();
        let bytes = fs::read(&path).unwrap();
        let second = FileEnrollmentAuthorityStore::new(&path)
            .load_or_create()
            .unwrap()
            .public_identity();
        assert_eq!(first, second);
        assert_eq!(fs::read(&path).unwrap(), bytes);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn returned_acceptance_must_match_local_authority_and_node() {
        let authority = EnrollmentAuthorityIdentity::generate();
        let node_identity = NodeIdentity::generate();
        let node = node_identity.public_identity();
        let grant = authority.create_grant(&node).unwrap();
        let record = EnrollmentRecord {
            format_version: ENROLLMENT_FORMAT_VERSION,
            acceptance: EnrollmentAcceptance::create(&grant, &node_identity).unwrap(),
            grant,
        };
        assert!(validate_enrollment_record(&authority, &node, record).is_ok());

        let other = EnrollmentAuthorityIdentity::generate();
        let grant = other.create_grant(&node).unwrap();
        let record = EnrollmentRecord {
            format_version: ENROLLMENT_FORMAT_VERSION,
            acceptance: EnrollmentAcceptance::create(&grant, &node_identity).unwrap(),
            grant,
        };
        assert!(validate_enrollment_record(&authority, &node, record).is_err());
    }
}
