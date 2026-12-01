# Personal Resource OS — Core Architecture v0.1

## Purpose

Personal Resource OS is a distributed resource manager. It discovers resources, describes them through a provider-agnostic model, and invokes capabilities through a single action boundary. It is not a distributed kernel: it does not schedule processes transparently, virtualize hardware, or replace operating-system security boundaries.

## Component boundaries

- **Core (`pros-core`)** owns the domain model, connector contract, resource registry, action routing, connector lifecycle, and event contract. It depends only on abstractions.
- **Connectors** translate an external system into Core resources and actions. Provider and protocol knowledge lives here. The initial connectors are local-machine and SSH.
- **Agent (`pros-agent`)** is a desktop-owned sidecar process. In Agent v0.2 it owns the existing local connector and performs local discovery and action execution over the versioned JSON Lines IPC boundary. Desktop ownership, graceful shutdown, and EOF cleanup remain the v0.1 lifecycle model.
- **Protocol (`pros-protocol`)** is the replaceable, versioned IPC/network boundary shared by agents and desktop clients. Transport and serialization choices belong here, not in the domain model.
- **Node identity (`pros-identity`)** owns persistent NodeId and Ed25519 key primitives plus the local file persistence boundary. It is separate from frozen Core identity and resource types.
- **Enrollment (`pros-enrollment`)** owns ResourceSpace, enrollment-authority, signed grant/acceptance, validation, and their per-user persistence boundaries. It does not depend on Core, UI, connectors, or transport.
- **Pairing (`pros-pairing`)** owns the temporary, transport-independent, human-authorized bootstrap state machine. It authenticates possession of an ephemeral invite, binds one existing Node public identity, and produces a narrow verified handoff to Enrollment; it does not create durable trust.
- **Desktop UI (`pros-desktop`)** is a separate Tauri/React component. Tauri IPC calls a thin Rust composition layer that owns Core, registry, policy, `AgentConnector`, and the direct SSH connector. React receives provider-neutral view data and never executes commands directly. Permanent Agent networking remains outside the implemented scope.

Dependencies point inward: Desktop composition/Agent -> Core; Connectors -> Core; React -> Tauri IPC DTOs. Core never depends on connectors, agents, transports, operating-system probes, serialization, or UI frameworks.

## Invariants

1. Everything discoverable is represented as a `Resource`.
2. What can be done is represented by `Capability`; execution is requested with an `Action`.
3. `mine`, `shared`, and `rented` are values of access/ownership metadata, never resource subclasses.
4. Connector output must use the same `Resource` schema regardless of origin. A connector may only discover resources carrying its own `ConnectorId`.
5. Resource identifiers are stable within a connector namespace and globally unique once qualified by connector identity. A connector cannot overwrite another connector's resource identifier. Repeated identical discovery is unchanged; changed discovery by the owning connector emits an updated event.
6. The registry accepts the provider-neutral `Resource` schema and has no dependency on concrete connectors; adding a connector does not require changing Core.
7. Capability and supported-operation checks precede permission checks; permission checks precede connector action dispatch. An invalid or unauthorized action never reaches `Connector::execute`. Permission policy is independent of connector-discovered resource data. Connectors may apply stricter checks but cannot bypass Core policy.
8. Connector identifiers are unique within a manager. Duplicate registration is an error rather than replacement.
9. Core state changes emit lifecycle-specific events through `EventBus`; consumers are replaceable and optional.
10. Domain models contain no transport, persistence, UI, or provider SDK types.
11. A NodeId identifies an Agent installation, not a user or a Resource. It is an independently generated `node:<uuid-v4>` value and is never derived from hostname, network addresses, usernames, or hardware metadata.
12. Node private key material remains in the local identity store. IPC exposes only NodeId, algorithm metadata, public key, and public-key fingerprint.
13. Enrollment is a trust binding between a control installation's ResourceSpace/Authority and an existing Node Identity. It is neither a user identity nor a Core ownership decision.
14. Authority and Node private keys never cross IPC. Enrollment uses only a signed authority grant and a narrow Node acceptance signature; there is no generic remote signing operation.
15. Existing malformed, unsupported, inconsistent, or signature-invalid authority/enrollment files are fatal trust-state errors. They are never silently deleted, regenerated, or replaced.
16. Pairing is temporary and capability-like: each session has a high-entropy one-time secret, expires, requires explicit human confirmation, and cannot reopen after a terminal transition.
17. The human-visible short authentication string (SAS) is only a transcript-comparison value. It is distinct from the PairingSecret and is never treated as sufficient cryptographic entropy or the sole authenticator.
18. Pairing completion identifies exactly one existing Node public identity. Enrollment remains the only durable trust record, and no PairingSecret enters an EnrollmentRecord.

## Core is explicitly forbidden from knowing

- Provider or vendor names, account models, API endpoints, SDKs, or product identifiers (for example cloud, GPU, identity, or storage vendors).
- Protocol-specific details such as SSH commands, local shell syntax, RPC framing, sockets, or authentication handshakes.
- Operating-system discovery mechanisms (`/proc`, WMI, system commands, registry keys, and similar probes).
- UI state, windowing frameworks, view models, or presentation formatting.
- Whether a resource is local or remote when applying domain rules.
- Special resource classes for ownership/access labels.

Provider names may appear in connector crates, connector configuration, opaque metadata, logs, and user-visible labels. Core may route by connector or capability identifiers, but it must never branch on their provider-specific values.

## Action flow

1. A client submits an `Action` naming a target resource and required capability.
2. `ActionEngine` loads the resource from `ResourceRegistry`.
3. The engine verifies that the resource advertises the capability and authorizes the requesting identity through `PolicyEngine`.
4. The engine routes the action to the connector that owns the resource.
5. The connector executes in its external system. `Ok(ActionResult)` means success; execution failures use `Err(CoreError)`.
6. Started, succeeded, or failed transitions are published through `EventBus`.

## Agent v0.2 live paths

Local discovery and execution use one provider-neutral connector identity and a separate transport boundary:

```text
React -> Tauri -> Core -> AgentConnector -> AgentManager JSONL IPC
      -> pros-agent -> LocalConnector -> local machine
```

`AgentConnector` deliberately exposes the existing `local` ConnectorId. The Agent is a transport and execution boundary, not a new resource provider, so local ResourceIds and ownership remain stable and the transport does not leak into user-visible identity. The desktop no longer instantiates `LocalConnector` in its normal runtime.

Remote Linux discovery and execution remain unchanged:

```text
React -> Tauri -> Core -> SSHConnector -> remote Linux machine
```

Both paths return the same `Resource` and `ActionResult` models. Agent unavailability is isolated as a connector failure, allowing other connector paths to refresh independently.

## Persistent local Node Identity v0.1

Before accepting Hello or becoming Ready, `pros-agent` loads or creates its Node Identity in the current user's platform application-data directory. The version-1 identity file contains an independently generated UUIDv4 NodeId and an Ed25519 keypair. A complete staging file is synchronized and published without overwriting an existing identity; concurrent creators load the same winner.

An existing identity is always parsed and validated, including format version, NodeId, algorithm, key sizes, and public/private consistency. Malformed, truncated, unsupported, or inconsistent data is a startup error. The Agent never deletes or silently regenerates a damaged identity.

NodeId, Core `IdentityId`, and `ResourceId` remain distinct:

- NodeId identifies the local Agent installation.
- `IdentityId` represents an authorization/request identity in Core.
- `ResourceId` identifies one Resource published by a connector; a node may eventually publish more than one Resource.

The desktop requests and retains the Agent's public Node Identity during startup. No Node Identity UI, generic signing API, or network identity transport exists.

## Local Enrollment v0.1

The desktop control installation owns one persistent `space:<uuid-v4>` ResourceSpaceId, one persistent `authority:<uuid-v4>` AuthorityId, and one Ed25519 authority keypair. The authority file is atomically created in the current user's platform application-data directory outside the repository. An existing file is fully validated and is never silently regenerated. Its private key remains on the desktop side and is not serializable through `pros-protocol`.

The authority pre-generates an `enrollment:<uuid-v4>` EnrollmentId and a fresh `nonce:<uuid-v4>`. It signs a deterministic, length-prefixed representation under `PROS:ENROLLMENT:GRANT:V1`. The signed fields, in fixed order, are domain version, EnrollmentId, ResourceSpaceId, AuthorityId, authority public key and fingerprint, NodeId, Node public key and fingerprint, and nonce.

The Agent verifies the grant against its exact persistent Node Identity, signs the matching immutable fields plus the grant signature under `PROS:ENROLLMENT:ACCEPTANCE:V1`, and atomically creates a separate EnrollmentRecord in its per-user application-data directory. The record contains public identity/trust material and signatures only. The desktop verifies both the authority grant and Node acceptance before declaring the Agent enrolled.

Startup uses the existing private managed stdio sidecar path:

```text
Desktop -> Hello -> Ping -> GetNodeIdentity -> GetEnrollmentStatus
        -> optional signed EnrollNode -> verified EnrollmentAccepted
```

Local auto-enrollment is permitted only because this Agent is a private sidecar child of the controlling desktop process under the same local user context. A record already bound to the same ResourceSpace, Authority, and authority public key is idempotently reused with the original EnrollmentId and without rewriting the file. Any different binding is an explicit conflict and cannot replace existing trust.

Identity namespaces remain separate:

- NodeId identifies a participating node installation.
- ResourceId identifies a Resource published through Core connectors.
- Core IdentityId identifies an authorization/request principal.
- WorkspaceId identifies a Core resource collection.
- ResourceSpaceId identifies an enrollment trust domain controlled by one installation.
- AuthorityId identifies the enrollment authority for that space.
- EnrollmentId identifies one persistent node-to-space binding.

Enrollment does not modify Resource attributes, ResourceId, ConnectorId, access metadata, or Core authorization. CEREBRO remains on the AgentConnector path; Oracle remains on the direct SSHConnector path.

## Pairing Core v0.1

Pairing Core is the reusable trust-bootstrap layer for a future human-authorized Add Device flow. A controller creates an expiring session and a versioned invite containing a CSPRNG-generated 256-bit PairingSecret. The secret is sensitive, redacted from `Debug` and `Display`, zeroized when dropped, and removed from a session when it becomes consumed, rejected, expired, or cancelled. Pairing sessions are ephemeral and stored behind an in-memory replaceable store boundary; Pairing v0.1 creates no persistent secret files.

The candidate constructs a fixed-order, length-prefixed transcript binding the pairing domain version, session, ResourceSpace and Authority public identity, its existing Node public identity, nonce, and validity times. Possession of the invite is authenticated with HMAC-SHA256 under `PROS:PAIRING:PROOF:V1`; the candidate Node separately signs the transcript hash through a narrowly scoped `PROS:PAIRING:NODE-PROOF:V1` identity operation. No arbitrary signing interface is exposed.

Both sides deterministically derive a six-digit grouped SAS under `PROS:PAIRING:SAS:V1` from the canonical transcript and both proofs. The SAS is for human comparison only. A valid MAC and Node proof do not enroll the candidate: the controller must explicitly confirm the exact candidate fingerprint and SAS before the session can be consumed. Consumption yields a `VerifiedPairing` containing public binding data and a transcript hash, which the existing Enrollment Authority can use to issue a grant to that exact Node. The PairingSecret is absent from this handoff and from durable Enrollment state.

The explicit states are `Created`, `WaitingForCandidate`, `CandidatePresented`, `AwaitingHumanConfirmation`, `Confirmed`, and `Consumed`, with `Rejected`, `Expired`, and `Cancelled` terminal alternatives. Consumed and other terminal sessions reject reuse and replay; a new attempt requires a new session identifier, nonce, and secret.

Pairing Core v0.1 is transport-independent. It implements no Add Device UI, QR representation, LAN discovery, mDNS, network listener, secure remote transport, P2P, relay, mesh, or resource sharing.

## Current milestone scope

Core v0.1 discovers one local machine and one Linux node reachable over SSH, describes both with the same schema (OS, CPU, memory, storage, and optional GPU facts), and executes a generic command through the Action API. The desktop lists these resources, displays stable attributes and advertised capabilities, and submits supported commands through Tauri IPC to the existing `ActionEngine`. Agent v0.2 remains in the local Resource data path only. Node Identity v0.1 and Enrollment v0.1 add persistent local identity and signed local trust binding without changing resources, actions, or Core authorization. Pairing Core v0.1 adds only the temporary, explicitly confirmed state machine and verified Enrollment handoff.

User accounts, remote enrollment transport, rendezvous codes, QR, Add Device UI, remote Agent network transport, TLS, mesh, sharing, compute sharing, scheduling, service mode, and marketplace behavior do not exist yet. Future remote Add Device enrollment must carry the existing pairing protocol over a secure temporary transport; the local trusted-sidecar assumption must not be exposed as a network enrollment API.

The intentionally narrow technical debt for the next Agent milestone is that IPC requests are serialized through one sidecar channel, have fixed request timeouts, and do not auto-restart a crashed Agent. These limits preserve the synchronous Core connector contract without introducing networking or lifecycle expansion prematurely.
