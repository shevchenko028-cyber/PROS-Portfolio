//! Transport-independent, human-authorized device pairing primitives.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use pros_enrollment::{AuthorityId, EnrollmentAuthorityPublicIdentity, ResourceSpaceId};
use pros_identity::{
    verify_pairing_node_proof_signature, NodeIdentity, NodePublicIdentity, PairingNodeProofPayload,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::str::FromStr;
use uuid::{Uuid, Variant, Version};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const PAIRING_FORMAT_VERSION: u32 = 1;
pub const PAIRING_DOMAIN_VERSION: u32 = 1;
pub const PAIRING_SECRET_BYTES: usize = 32;
const TRANSCRIPT_DOMAIN: &[u8] = b"PROS:PAIRING:TRANSCRIPT:V1\0";
const PROOF_DOMAIN: &[u8] = b"PROS:PAIRING:PROOF:V1\0";
const SAS_DOMAIN: &[u8] = b"PROS:PAIRING:SAS:V1\0";

macro_rules! typed_id {
    ($name:ident, $prefix:literal) => {
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn generate() -> Self {
                Self(format!(
                    concat!($prefix, ":{}"),
                    Uuid::new_v4().hyphenated()
                ))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = PairingError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                let Some(uuid_text) = value.strip_prefix(concat!($prefix, ":")) else {
                    return Err(PairingError::InvalidIdentifier(stringify!($name)));
                };
                let uuid = Uuid::parse_str(uuid_text)
                    .map_err(|_| PairingError::InvalidIdentifier(stringify!($name)))?;
                if uuid.get_variant() != Variant::RFC4122
                    || uuid.get_version() != Some(Version::Random)
                {
                    return Err(PairingError::InvalidIdentifier(stringify!($name)));
                }
                Ok(Self(format!(concat!($prefix, ":{}"), uuid.hyphenated())))
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let value = String::deserialize(deserializer)?;
                Self::from_str(&value).map_err(serde::de::Error::custom)
            }
        }
    };
}

typed_id!(PairingSessionId, "pairing");
typed_id!(PairingNonce, "pairing-nonce");

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PairingSecret([u8; PAIRING_SECRET_BYTES]);

impl PairingSecret {
    pub fn generate() -> Self {
        let mut bytes = [0_u8; PAIRING_SECRET_BYTES];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn entropy_bits(&self) -> usize {
        self.0.len() * 8
    }
}

impl fmt::Debug for PairingSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PairingSecret([REDACTED])")
    }
}

impl fmt::Display for PairingSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

impl Serialize for PairingSecret {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(self.0));
        serializer.serialize_str(encoded.as_str())
    }
}

impl<'de> Deserialize<'de> for PairingSecret {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = Zeroizing::new(String::deserialize(deserializer)?);
        let bytes: [u8; PAIRING_SECRET_BYTES] = URL_SAFE_NO_PAD
            .decode(encoded.as_bytes())
            .map_err(serde::de::Error::custom)?
            .try_into()
            .map_err(|_| serde::de::Error::custom("PairingSecret must contain 256 bits"))?;
        Ok(Self(bytes))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingInvite {
    pub format_version: u32,
    pub domain_version: u32,
    pub pairing_session_id: PairingSessionId,
    pub authority: EnrollmentAuthorityPublicIdentity,
    pub created_at: u64,
    pub expires_at: u64,
    pub nonce: PairingNonce,
    pub pairing_secret: PairingSecret,
}

impl PairingInvite {
    pub fn validate(&self, now: u64) -> Result<(), PairingError> {
        if self.format_version != PAIRING_FORMAT_VERSION
            || self.domain_version != PAIRING_DOMAIN_VERSION
        {
            return Err(PairingError::UnsupportedVersion);
        }
        self.authority
            .validate()
            .map_err(|_| PairingError::InvalidAuthorityIdentity)?;
        if self.created_at >= self.expires_at {
            return Err(PairingError::InvalidExpiration);
        }
        if now >= self.expires_at {
            return Err(PairingError::SessionExpired);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingTranscript {
    pub domain_version: u32,
    pub pairing_session_id: PairingSessionId,
    pub resource_space_id: ResourceSpaceId,
    pub authority_id: AuthorityId,
    pub authority_key_algorithm: String,
    pub authority_public_key: String,
    pub authority_public_key_fingerprint: String,
    pub candidate: NodePublicIdentity,
    pub nonce: PairingNonce,
    pub created_at: u64,
    pub expires_at: u64,
}

impl PairingTranscript {
    fn from_invite(invite: &PairingInvite, candidate: NodePublicIdentity) -> Self {
        Self {
            domain_version: invite.domain_version,
            pairing_session_id: invite.pairing_session_id.clone(),
            resource_space_id: invite.authority.resource_space_id.clone(),
            authority_id: invite.authority.authority_id.clone(),
            authority_key_algorithm: invite.authority.key_algorithm.clone(),
            authority_public_key: invite.authority.public_key.clone(),
            authority_public_key_fingerprint: invite.authority.public_key_fingerprint.clone(),
            candidate,
            nonce: invite.nonce.clone(),
            created_at: invite.created_at,
            expires_at: invite.expires_at,
        }
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        canonical(
            TRANSCRIPT_DOMAIN,
            self.domain_version,
            &[
                self.pairing_session_id.as_str(),
                self.resource_space_id.as_str(),
                self.authority_id.as_str(),
                &self.authority_key_algorithm,
                &self.authority_public_key,
                &self.authority_public_key_fingerprint,
                self.candidate.node_id.as_str(),
                &self.candidate.key_algorithm,
                &self.candidate.public_key,
                &self.candidate.public_key_fingerprint,
                self.nonce.as_str(),
                &self.created_at.to_string(),
                &self.expires_at.to_string(),
            ],
        )
    }

    pub fn hash_bytes(&self) -> [u8; 32] {
        Sha256::digest(self.canonical_bytes()).into()
    }

    pub fn hash_fingerprint(&self) -> String {
        hex_fingerprint(&self.hash_bytes())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PairingSecretProof(String);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NodePairingProof(String);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PairingVerificationCode(String);

impl PairingVerificationCode {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PairingVerificationCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingCandidate {
    pub transcript: PairingTranscript,
    pub secret_proof: PairingSecretProof,
    pub node_proof: NodePairingProof,
    pub verification_code: PairingVerificationCode,
}

impl PairingCandidate {
    pub fn create(
        invite: &PairingInvite,
        node: &NodeIdentity,
        now: u64,
    ) -> Result<Self, PairingError> {
        invite.validate(now)?;
        let transcript = PairingTranscript::from_invite(invite, node.public_identity());
        let secret_proof = create_secret_proof(&invite.pairing_secret, &transcript);
        let payload = PairingNodeProofPayload::from_transcript_hash(transcript.hash_bytes());
        let node_proof = NodePairingProof(node.sign_pairing_node_proof(&payload));
        let verification_code = derive_sas(&transcript, &secret_proof, &node_proof);
        Ok(Self {
            transcript,
            secret_proof,
            node_proof,
            verification_code,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingVerification {
    pub pairing_session_id: PairingSessionId,
    pub candidate_fingerprint: String,
    pub sas: PairingVerificationCode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingSessionState {
    Created,
    WaitingForCandidate,
    CandidatePresented,
    AwaitingHumanConfirmation,
    Confirmed,
    Consumed,
    Rejected,
    Expired,
    Cancelled,
}

impl PairingSessionState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Consumed | Self::Rejected | Self::Expired | Self::Cancelled
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedPairing {
    pub pairing_session_id: PairingSessionId,
    pub resource_space_id: ResourceSpaceId,
    pub authority_id: AuthorityId,
    pub node_public_identity: NodePublicIdentity,
    pub transcript_hash: String,
}

pub struct PairingSession {
    pairing_session_id: PairingSessionId,
    authority: EnrollmentAuthorityPublicIdentity,
    created_at: u64,
    expires_at: u64,
    nonce: PairingNonce,
    secret: Option<PairingSecret>,
    state: PairingSessionState,
    candidate: Option<PairingCandidate>,
    verification: Option<PairingVerification>,
}

impl PairingSession {
    pub fn create(
        authority: EnrollmentAuthorityPublicIdentity,
        created_at: u64,
        lifetime_seconds: u64,
    ) -> Result<Self, PairingError> {
        authority
            .validate()
            .map_err(|_| PairingError::InvalidAuthorityIdentity)?;
        if lifetime_seconds == 0 {
            return Err(PairingError::InvalidExpiration);
        }
        let expires_at = created_at
            .checked_add(lifetime_seconds)
            .ok_or(PairingError::InvalidExpiration)?;
        Ok(Self {
            pairing_session_id: PairingSessionId::generate(),
            authority,
            created_at,
            expires_at,
            nonce: PairingNonce::generate(),
            secret: Some(PairingSecret::generate()),
            state: PairingSessionState::Created,
            candidate: None,
            verification: None,
        })
    }

    pub fn id(&self) -> &PairingSessionId {
        &self.pairing_session_id
    }

    pub fn state(&self) -> PairingSessionState {
        self.state
    }

    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn create_invite(&mut self, now: u64) -> Result<PairingInvite, PairingError> {
        self.require_state(PairingSessionState::Created, "create invite")?;
        self.ensure_not_expired(now)?;
        self.state = PairingSessionState::WaitingForCandidate;
        Ok(PairingInvite {
            format_version: PAIRING_FORMAT_VERSION,
            domain_version: PAIRING_DOMAIN_VERSION,
            pairing_session_id: self.pairing_session_id.clone(),
            authority: self.authority.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
            nonce: self.nonce.clone(),
            pairing_secret: self
                .secret
                .as_ref()
                .ok_or(PairingError::SecretUnavailable)?
                .clone(),
        })
    }

    pub fn present_candidate(
        &mut self,
        candidate: PairingCandidate,
        now: u64,
    ) -> Result<(), PairingError> {
        self.require_state(
            PairingSessionState::WaitingForCandidate,
            "present candidate",
        )?;
        self.ensure_not_expired(now)?;
        let expected = PairingTranscript {
            domain_version: PAIRING_DOMAIN_VERSION,
            pairing_session_id: self.pairing_session_id.clone(),
            resource_space_id: self.authority.resource_space_id.clone(),
            authority_id: self.authority.authority_id.clone(),
            authority_key_algorithm: self.authority.key_algorithm.clone(),
            authority_public_key: self.authority.public_key.clone(),
            authority_public_key_fingerprint: self.authority.public_key_fingerprint.clone(),
            candidate: candidate.transcript.candidate.clone(),
            nonce: self.nonce.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
        };
        expected
            .candidate
            .validate()
            .map_err(|_| PairingError::InvalidNodeIdentity)?;
        if candidate.transcript != expected {
            return Err(PairingError::TranscriptMismatch);
        }
        verify_secret_proof(
            self.secret
                .as_ref()
                .ok_or(PairingError::SecretUnavailable)?,
            &candidate.transcript,
            &candidate.secret_proof,
        )?;
        let payload =
            PairingNodeProofPayload::from_transcript_hash(candidate.transcript.hash_bytes());
        verify_pairing_node_proof_signature(
            &candidate.transcript.candidate,
            &payload,
            &candidate.node_proof.0,
        )
        .map_err(|_| PairingError::InvalidNodeProof)?;
        if candidate.verification_code
            != derive_sas(
                &candidate.transcript,
                &candidate.secret_proof,
                &candidate.node_proof,
            )
        {
            return Err(PairingError::InvalidVerificationCode);
        }
        self.candidate = Some(candidate);
        self.state = PairingSessionState::CandidatePresented;
        Ok(())
    }

    pub fn await_human_confirmation(
        &mut self,
        now: u64,
    ) -> Result<PairingVerification, PairingError> {
        self.require_state(
            PairingSessionState::CandidatePresented,
            "await human confirmation",
        )?;
        self.ensure_not_expired(now)?;
        let candidate = self
            .candidate
            .as_ref()
            .ok_or(PairingError::CandidateUnavailable)?;
        let verification = PairingVerification {
            pairing_session_id: self.pairing_session_id.clone(),
            candidate_fingerprint: candidate
                .transcript
                .candidate
                .public_key_fingerprint
                .clone(),
            sas: candidate.verification_code.clone(),
        };
        self.verification = Some(verification.clone());
        self.state = PairingSessionState::AwaitingHumanConfirmation;
        Ok(verification)
    }

    pub fn confirm(
        &mut self,
        candidate_fingerprint: &str,
        sas: &str,
        now: u64,
    ) -> Result<(), PairingError> {
        self.require_state(
            PairingSessionState::AwaitingHumanConfirmation,
            "confirm pairing",
        )?;
        self.ensure_not_expired(now)?;
        let verification = self
            .verification
            .as_ref()
            .ok_or(PairingError::CandidateUnavailable)?;
        if verification.candidate_fingerprint != candidate_fingerprint {
            return Err(PairingError::CandidateFingerprintMismatch);
        }
        if verification.sas.as_str() != sas {
            return Err(PairingError::SasMismatch);
        }
        self.state = PairingSessionState::Confirmed;
        Ok(())
    }

    pub fn consume(&mut self, now: u64) -> Result<VerifiedPairing, PairingError> {
        self.require_state(PairingSessionState::Confirmed, "consume pairing")?;
        self.ensure_not_expired(now)?;
        let candidate = self
            .candidate
            .take()
            .ok_or(PairingError::CandidateUnavailable)?;
        let transcript_hash = candidate.transcript.hash_fingerprint();
        let verified = VerifiedPairing {
            pairing_session_id: self.pairing_session_id.clone(),
            resource_space_id: self.authority.resource_space_id.clone(),
            authority_id: self.authority.authority_id.clone(),
            node_public_identity: candidate.transcript.candidate,
            transcript_hash,
        };
        self.secret.take();
        self.verification = None;
        self.state = PairingSessionState::Consumed;
        Ok(verified)
    }

    pub fn cancel(&mut self, now: u64) -> Result<(), PairingError> {
        self.ensure_not_terminal("cancel pairing")?;
        self.ensure_not_expired(now)?;
        if self.state == PairingSessionState::Confirmed {
            return Err(PairingError::InvalidState {
                current: self.state,
                operation: "cancel pairing",
            });
        }
        self.finish(PairingSessionState::Cancelled);
        Ok(())
    }

    pub fn reject(&mut self, now: u64) -> Result<(), PairingError> {
        if !matches!(
            self.state,
            PairingSessionState::CandidatePresented
                | PairingSessionState::AwaitingHumanConfirmation
        ) {
            return Err(PairingError::InvalidState {
                current: self.state,
                operation: "reject pairing",
            });
        }
        self.ensure_not_expired(now)?;
        self.finish(PairingSessionState::Rejected);
        Ok(())
    }

    pub fn expire(&mut self, now: u64) -> Result<(), PairingError> {
        self.ensure_not_terminal("expire pairing")?;
        if now < self.expires_at {
            return Err(PairingError::NotExpired);
        }
        self.finish(PairingSessionState::Expired);
        Ok(())
    }

    fn require_state(
        &self,
        expected: PairingSessionState,
        operation: &'static str,
    ) -> Result<(), PairingError> {
        if self.state != expected {
            return Err(PairingError::InvalidState {
                current: self.state,
                operation,
            });
        }
        Ok(())
    }

    fn ensure_not_terminal(&self, operation: &'static str) -> Result<(), PairingError> {
        if self.state.is_terminal() {
            return Err(PairingError::InvalidState {
                current: self.state,
                operation,
            });
        }
        Ok(())
    }

    fn ensure_not_expired(&mut self, now: u64) -> Result<(), PairingError> {
        if now >= self.expires_at {
            self.finish(PairingSessionState::Expired);
            return Err(PairingError::SessionExpired);
        }
        Ok(())
    }

    fn finish(&mut self, state: PairingSessionState) {
        self.secret.take();
        self.candidate = None;
        self.verification = None;
        self.state = state;
    }
}

impl fmt::Debug for PairingSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PairingSession")
            .field("pairing_session_id", &self.pairing_session_id)
            .field("authority", &self.authority)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("nonce", &self.nonce)
            .field("secret", &"[REDACTED]")
            .field("state", &self.state)
            .field("candidate_present", &self.candidate.is_some())
            .finish()
    }
}

pub trait PairingSessionStore {
    fn insert(&mut self, session: PairingSession) -> Result<(), PairingError>;
    fn get(&self, id: &PairingSessionId) -> Option<&PairingSession>;
    fn get_mut(&mut self, id: &PairingSessionId) -> Option<&mut PairingSession>;
}

#[derive(Default)]
pub struct InMemoryPairingSessionStore {
    sessions: BTreeMap<PairingSessionId, PairingSession>,
}

impl PairingSessionStore for InMemoryPairingSessionStore {
    fn insert(&mut self, session: PairingSession) -> Result<(), PairingError> {
        if self.sessions.contains_key(session.id()) {
            return Err(PairingError::DuplicateSession);
        }
        self.sessions.insert(session.id().clone(), session);
        Ok(())
    }

    fn get(&self, id: &PairingSessionId) -> Option<&PairingSession> {
        self.sessions.get(id)
    }

    fn get_mut(&mut self, id: &PairingSessionId) -> Option<&mut PairingSession> {
        self.sessions.get_mut(id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingError {
    InvalidIdentifier(&'static str),
    InvalidAuthorityIdentity,
    InvalidNodeIdentity,
    UnsupportedVersion,
    InvalidExpiration,
    NotExpired,
    SessionExpired,
    SecretUnavailable,
    CandidateUnavailable,
    TranscriptMismatch,
    InvalidSecretProof,
    InvalidNodeProof,
    InvalidVerificationCode,
    CandidateFingerprintMismatch,
    SasMismatch,
    InvalidState {
        current: PairingSessionState,
        operation: &'static str,
    },
    DuplicateSession,
}

impl fmt::Display for PairingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier(kind) => write!(formatter, "invalid {kind}"),
            Self::InvalidAuthorityIdentity => {
                formatter.write_str("invalid pairing authority identity")
            }
            Self::InvalidNodeIdentity => {
                formatter.write_str("invalid pairing candidate Node identity")
            }
            Self::UnsupportedVersion => formatter.write_str("unsupported pairing version"),
            Self::InvalidExpiration => formatter.write_str("invalid pairing expiration"),
            Self::NotExpired => formatter.write_str("pairing session has not expired"),
            Self::SessionExpired => formatter.write_str("pairing session expired"),
            Self::SecretUnavailable => formatter.write_str("pairing secret is unavailable"),
            Self::CandidateUnavailable => formatter.write_str("pairing candidate is unavailable"),
            Self::TranscriptMismatch => {
                formatter.write_str("pairing transcript does not match the session")
            }
            Self::InvalidSecretProof => formatter.write_str("invalid pairing-secret proof"),
            Self::InvalidNodeProof => formatter.write_str("invalid Node pairing proof"),
            Self::InvalidVerificationCode => {
                formatter.write_str("invalid pairing verification code")
            }
            Self::CandidateFingerprintMismatch => {
                formatter.write_str("candidate fingerprint confirmation does not match")
            }
            Self::SasMismatch => formatter.write_str("human verification code does not match"),
            Self::InvalidState { current, operation } => write!(
                formatter,
                "cannot {operation} while pairing session is {current:?}"
            ),
            Self::DuplicateSession => formatter.write_str("pairing session ID is already stored"),
        }
    }
}

impl std::error::Error for PairingError {}

fn create_secret_proof(
    secret: &PairingSecret,
    transcript: &PairingTranscript,
) -> PairingSecretProof {
    let mut mac = Hmac::<Sha256>::new_from_slice(&secret.0)
        .expect("HMAC-SHA256 accepts a 256-bit pairing secret");
    mac.update(PROOF_DOMAIN);
    mac.update(&PAIRING_DOMAIN_VERSION.to_be_bytes());
    let canonical = transcript.canonical_bytes();
    mac.update(&(canonical.len() as u64).to_be_bytes());
    mac.update(&canonical);
    PairingSecretProof(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

fn verify_secret_proof(
    secret: &PairingSecret,
    transcript: &PairingTranscript,
    proof: &PairingSecretProof,
) -> Result<(), PairingError> {
    let proof_bytes = URL_SAFE_NO_PAD
        .decode(&proof.0)
        .map_err(|_| PairingError::InvalidSecretProof)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&secret.0)
        .expect("HMAC-SHA256 accepts a 256-bit pairing secret");
    mac.update(PROOF_DOMAIN);
    mac.update(&PAIRING_DOMAIN_VERSION.to_be_bytes());
    let canonical = transcript.canonical_bytes();
    mac.update(&(canonical.len() as u64).to_be_bytes());
    mac.update(&canonical);
    mac.verify_slice(&proof_bytes)
        .map_err(|_| PairingError::InvalidSecretProof)
}

fn derive_sas(
    transcript: &PairingTranscript,
    secret_proof: &PairingSecretProof,
    node_proof: &NodePairingProof,
) -> PairingVerificationCode {
    let canonical = transcript.canonical_bytes();
    let mut hasher = Sha256::new();
    hasher.update(SAS_DOMAIN);
    hasher.update(PAIRING_DOMAIN_VERSION.to_be_bytes());
    hasher.update((canonical.len() as u64).to_be_bytes());
    hasher.update(&canonical);
    update_length_prefixed(&mut hasher, secret_proof.0.as_bytes());
    update_length_prefixed(&mut hasher, node_proof.0.as_bytes());
    let seed: [u8; 32] = hasher.finalize().into();
    let number = unbiased_six_digits(seed);
    PairingVerificationCode(format!("{:03} {:03}", number / 1000, number % 1000))
}

fn unbiased_six_digits(mut digest: [u8; 32]) -> u32 {
    const RANGE: u64 = 1_000_000;
    const LIMIT: u64 = (1_u64 << 32) / RANGE * RANGE;
    let mut counter = 0_u32;
    loop {
        for chunk in digest.chunks_exact(4) {
            let value = u32::from_be_bytes(chunk.try_into().expect("four-byte chunk")) as u64;
            if value < LIMIT {
                return (value % RANGE) as u32;
            }
        }
        counter = counter.wrapping_add(1);
        let mut hasher = Sha256::new();
        hasher.update(SAS_DOMAIN);
        hasher.update(digest);
        hasher.update(counter.to_be_bytes());
        digest = hasher.finalize().into();
    }
}

fn update_length_prefixed(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

fn canonical(domain: &[u8], version: u32, fields: &[&str]) -> Vec<u8> {
    let mut bytes = domain.to_vec();
    bytes.extend_from_slice(&version.to_be_bytes());
    for field in fields {
        let value = field.as_bytes();
        let length = u32::try_from(value.len()).expect("pairing field length exceeds u32");
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(value);
    }
    bytes
}

fn hex_fingerprint(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(7 + bytes.len() * 2);
    encoded.push_str("sha256:");
    for byte in bytes {
        write!(&mut encoded, "{byte:02x}").expect("writing to a String cannot fail");
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use pros_enrollment::EnrollmentAuthorityIdentity;

    const NOW: u64 = 1_800_000_000;
    const LIFETIME: u64 = 300;

    struct Fixture {
        authority: EnrollmentAuthorityIdentity,
        node: NodeIdentity,
        session: PairingSession,
        invite: PairingInvite,
        candidate: PairingCandidate,
    }

    fn fixture() -> Fixture {
        let authority = EnrollmentAuthorityIdentity::generate();
        let node = NodeIdentity::generate();
        let mut session =
            PairingSession::create(authority.public_identity(), NOW, LIFETIME).unwrap();
        let invite = session.create_invite(NOW).unwrap();
        let candidate = PairingCandidate::create(&invite, &node, NOW).unwrap();
        Fixture {
            authority,
            node,
            session,
            invite,
            candidate,
        }
    }

    fn alter_first(value: &mut String) {
        let replacement = if value.starts_with('A') { "B" } else { "A" };
        value.replace_range(..1, replacement);
    }

    fn reach_confirmation(fixture: &mut Fixture) -> PairingVerification {
        fixture
            .session
            .present_candidate(fixture.candidate.clone(), NOW)
            .unwrap();
        fixture.session.await_human_confirmation(NOW).unwrap()
    }

    #[test]
    fn generated_ids_nonces_and_secrets_are_distinct_and_valid() {
        let first = PairingSessionId::generate();
        let second = PairingSessionId::generate();
        assert_ne!(first, second);
        assert_eq!(PairingSessionId::from_str(first.as_str()).unwrap(), first);
        assert_ne!(PairingNonce::generate(), PairingNonce::generate());
        let first_secret = PairingSecret::generate();
        let second_secret = PairingSecret::generate();
        assert_eq!(first_secret.entropy_bits(), 256);
        assert_ne!(first_secret.0, second_secret.0);
    }

    #[test]
    fn secret_debug_and_display_are_redacted_while_invite_round_trips() {
        let fixture = fixture();
        let encoded_secret = URL_SAFE_NO_PAD.encode(fixture.invite.pairing_secret.0);
        assert!(!format!("{:?}", fixture.invite.pairing_secret).contains(&encoded_secret));
        assert!(!fixture
            .invite
            .pairing_secret
            .to_string()
            .contains(&encoded_secret));
        let json = serde_json::to_string(&fixture.invite).unwrap();
        let decoded: PairingInvite = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, fixture.invite);
        assert!(!format!("{:?}", fixture.invite).contains(&encoded_secret));
    }

    #[test]
    fn session_starts_created_and_invite_moves_it_to_waiting() {
        let authority = EnrollmentAuthorityIdentity::generate();
        let mut session =
            PairingSession::create(authority.public_identity(), NOW, LIFETIME).unwrap();
        assert_eq!(session.state(), PairingSessionState::Created);
        assert_eq!(session.created_at(), NOW);
        assert_eq!(session.expires_at(), NOW + LIFETIME);
        let invite = session.create_invite(NOW).unwrap();
        assert_eq!(invite.pairing_session_id, *session.id());
        assert_eq!(session.state(), PairingSessionState::WaitingForCandidate);
    }

    #[test]
    fn expiration_cancel_and_rejection_are_terminal() {
        let mut expired = fixture();
        assert_eq!(
            expired
                .session
                .present_candidate(expired.candidate, NOW + LIFETIME),
            Err(PairingError::SessionExpired)
        );
        assert_eq!(expired.session.state(), PairingSessionState::Expired);
        assert!(expired.session.create_invite(NOW).is_err());

        let mut cancelled = fixture();
        cancelled.session.cancel(NOW).unwrap();
        assert_eq!(cancelled.session.state(), PairingSessionState::Cancelled);
        assert!(cancelled
            .session
            .present_candidate(cancelled.candidate, NOW)
            .is_err());

        let mut rejected = fixture();
        rejected
            .session
            .present_candidate(rejected.candidate.clone(), NOW)
            .unwrap();
        rejected.session.reject(NOW).unwrap();
        assert_eq!(rejected.session.state(), PairingSessionState::Rejected);
        assert!(rejected.session.await_human_confirmation(NOW).is_err());
    }

    #[test]
    fn correct_secret_and_node_proofs_bind_candidate() {
        let mut fixture = fixture();
        fixture
            .session
            .present_candidate(fixture.candidate.clone(), NOW)
            .unwrap();
        assert_eq!(
            fixture.session.state(),
            PairingSessionState::CandidatePresented
        );
        assert_eq!(
            fixture.candidate.transcript.candidate,
            fixture.node.public_identity()
        );
    }

    #[test]
    fn wrong_secret_and_modified_transcript_fields_fail() {
        let mut missing_proof = fixture();
        missing_proof.candidate.secret_proof.0.clear();
        assert_eq!(
            missing_proof
                .session
                .present_candidate(missing_proof.candidate, NOW),
            Err(PairingError::InvalidSecretProof)
        );

        let mut wrong_secret = fixture();
        let mut invite = wrong_secret.invite.clone();
        invite.pairing_secret = PairingSecret::generate();
        let candidate = PairingCandidate::create(&invite, &wrong_secret.node, NOW).unwrap();
        assert_eq!(
            wrong_secret.session.present_candidate(candidate, NOW),
            Err(PairingError::InvalidSecretProof)
        );

        for mutate in 0..5 {
            let mut fixture = fixture();
            match mutate {
                0 => fixture.candidate.transcript.resource_space_id = ResourceSpaceId::generate(),
                1 => fixture.candidate.transcript.authority_id = AuthorityId::generate(),
                2 => {
                    fixture.candidate.transcript.candidate =
                        NodeIdentity::generate().public_identity()
                }
                3 => fixture.candidate.transcript.nonce = PairingNonce::generate(),
                _ => fixture.candidate.transcript.expires_at += 1,
            }
            assert!(fixture
                .session
                .present_candidate(fixture.candidate, NOW)
                .is_err());
        }
    }

    #[test]
    fn candidate_identity_component_changes_are_rejected() {
        for mutate in 0..3 {
            let mut fixture = fixture();
            match mutate {
                0 => {
                    fixture.candidate.transcript.candidate.node_id =
                        NodeIdentity::generate().public_identity().node_id
                }
                1 => {
                    fixture.candidate.transcript.candidate.public_key =
                        NodeIdentity::generate().public_identity().public_key
                }
                _ => {
                    fixture
                        .candidate
                        .transcript
                        .candidate
                        .public_key_fingerprint = "sha256:changed".into()
                }
            }
            assert!(fixture
                .session
                .present_candidate(fixture.candidate, NOW)
                .is_err());
        }
    }

    #[test]
    fn node_proof_rejects_wrong_key_and_tampered_signature() {
        let mut tampered = fixture();
        alter_first(&mut tampered.candidate.node_proof.0);
        assert_eq!(
            tampered.session.present_candidate(tampered.candidate, NOW),
            Err(PairingError::InvalidNodeProof)
        );

        let mut wrong_node = fixture();
        let other = NodeIdentity::generate();
        let payload = PairingNodeProofPayload::from_transcript_hash(
            wrong_node.candidate.transcript.hash_bytes(),
        );
        wrong_node.candidate.node_proof = NodePairingProof(other.sign_pairing_node_proof(&payload));
        assert_eq!(
            wrong_node
                .session
                .present_candidate(wrong_node.candidate, NOW),
            Err(PairingError::InvalidNodeProof)
        );
    }

    #[test]
    fn sas_is_deterministic_human_readable_and_transcript_bound() {
        let fixture = fixture();
        let first = derive_sas(
            &fixture.candidate.transcript,
            &fixture.candidate.secret_proof,
            &fixture.candidate.node_proof,
        );
        assert_eq!(first, fixture.candidate.verification_code);
        assert_eq!(first.as_str().len(), 7);
        assert_eq!(first.as_str().as_bytes()[3], b' ');
        assert!(first.as_str().chars().enumerate().all(|(index, value)| {
            index == 3 && value == ' ' || index != 3 && value.is_ascii_digit()
        }));

        let mut changed = fixture.candidate.transcript.clone();
        changed.nonce = PairingNonce::generate();
        assert_ne!(
            first,
            derive_sas(
                &changed,
                &fixture.candidate.secret_proof,
                &fixture.candidate.node_proof
            )
        );
        let mut changed_node = fixture.candidate.transcript.clone();
        changed_node.candidate = NodeIdentity::generate().public_identity();
        assert_ne!(
            first,
            derive_sas(
                &changed_node,
                &fixture.candidate.secret_proof,
                &fixture.candidate.node_proof
            )
        );
    }

    #[test]
    fn explicit_human_confirmation_is_mandatory_and_exact() {
        let mut fixture = fixture();
        assert!(fixture.session.consume(NOW).is_err());
        let verification = reach_confirmation(&mut fixture);
        assert_eq!(
            fixture
                .session
                .confirm(&verification.candidate_fingerprint, "000 000", NOW),
            Err(PairingError::SasMismatch)
        );
        assert_eq!(
            fixture
                .session
                .confirm("sha256:wrong", verification.sas.as_str(), NOW),
            Err(PairingError::CandidateFingerprintMismatch)
        );
        fixture
            .session
            .confirm(
                &verification.candidate_fingerprint,
                verification.sas.as_str(),
                NOW,
            )
            .unwrap();
        assert_eq!(fixture.session.state(), PairingSessionState::Confirmed);
    }

    #[test]
    fn consumption_is_one_time_and_cannot_bind_second_node() {
        let mut fixture = fixture();
        let verification = reach_confirmation(&mut fixture);
        fixture
            .session
            .confirm(
                &verification.candidate_fingerprint,
                verification.sas.as_str(),
                NOW,
            )
            .unwrap();
        let verified = fixture.session.consume(NOW).unwrap();
        assert_eq!(
            verified.node_public_identity,
            fixture.node.public_identity()
        );
        assert_eq!(fixture.session.state(), PairingSessionState::Consumed);
        assert!(fixture.session.consume(NOW).is_err());
        let replay =
            PairingCandidate::create(&fixture.invite, &NodeIdentity::generate(), NOW).unwrap();
        assert!(fixture.session.present_candidate(replay, NOW).is_err());
    }

    #[test]
    fn verified_pairing_hands_exact_node_to_existing_enrollment() {
        let mut fixture = fixture();
        let verification = reach_confirmation(&mut fixture);
        fixture
            .session
            .confirm(
                &verification.candidate_fingerprint,
                verification.sas.as_str(),
                NOW,
            )
            .unwrap();
        let verified = fixture.session.consume(NOW).unwrap();
        assert_eq!(
            verified.resource_space_id,
            fixture.authority.public_identity().resource_space_id
        );
        assert_eq!(
            verified.authority_id,
            fixture.authority.public_identity().authority_id
        );
        assert_eq!(
            verified.node_public_identity,
            fixture.node.public_identity()
        );
        let debug = format!("{verified:?}");
        assert!(!debug.contains("PairingSecret"));
        assert!(!debug.contains("pairing_secret"));

        let grant = fixture
            .authority
            .create_grant(&verified.node_public_identity)
            .unwrap();
        assert!(grant
            .verify_from(
                &fixture.authority.public_identity(),
                &verified.node_public_identity
            )
            .is_ok());
    }

    #[test]
    fn in_memory_store_rejects_duplicate_ids() {
        let authority = EnrollmentAuthorityIdentity::generate();
        let session = PairingSession::create(authority.public_identity(), NOW, LIFETIME).unwrap();
        let id = session.id().clone();
        let mut store = InMemoryPairingSessionStore::default();
        store.insert(session).unwrap();
        assert_eq!(
            store.get(&id).unwrap().state(),
            PairingSessionState::Created
        );
        let mut duplicate =
            PairingSession::create(authority.public_identity(), NOW, LIFETIME).unwrap();
        duplicate.pairing_session_id = id.clone();
        assert_eq!(store.insert(duplicate), Err(PairingError::DuplicateSession));
        store.get_mut(&id).unwrap().cancel(NOW).unwrap();
        assert_eq!(
            store.get(&id).unwrap().state(),
            PairingSessionState::Cancelled
        );
    }

    #[test]
    fn transcript_encoding_is_fixed_order_and_not_json_dependent() {
        let fixture = fixture();
        let first = fixture.candidate.transcript.canonical_bytes();
        let second = fixture.candidate.transcript.canonical_bytes();
        assert_eq!(first, second);
        assert!(first.starts_with(TRANSCRIPT_DOMAIN));
        assert!(!first.starts_with(b"{"));
    }
}
