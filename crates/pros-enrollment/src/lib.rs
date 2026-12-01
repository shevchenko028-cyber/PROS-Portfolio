//! Persistent, provider-neutral enrollment trust primitives.

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use directories::BaseDirs;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use pros_identity::{
    verify_enrollment_acceptance_signature, EnrollmentAcceptanceFields,
    EnrollmentAcceptancePayload, NodeIdentity, NodePublicIdentity,
};
use rand_core::OsRng;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use uuid::{Uuid, Variant, Version};

pub const ENROLLMENT_FORMAT_VERSION: u32 = 1;
pub const ENROLLMENT_DOMAIN_VERSION: u32 = 1;
pub const AUTHORITY_KEY_ALGORITHM: &str = "ed25519";
const GRANT_DOMAIN: &[u8] = b"PROS:ENROLLMENT:GRANT:V1\0";

macro_rules! typed_id {
    ($name:ident, $prefix:literal) => {
        #[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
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
            type Err = EnrollmentError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                let Some(uuid_text) = value.strip_prefix(concat!($prefix, ":")) else {
                    return Err(EnrollmentError::InvalidIdentifier {
                        kind: stringify!($name),
                    });
                };
                let uuid =
                    Uuid::parse_str(uuid_text).map_err(|_| EnrollmentError::InvalidIdentifier {
                        kind: stringify!($name),
                    })?;
                if uuid.get_variant() != Variant::RFC4122
                    || uuid.get_version() != Some(Version::Random)
                {
                    return Err(EnrollmentError::InvalidIdentifier {
                        kind: stringify!($name),
                    });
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

typed_id!(ResourceSpaceId, "space");
typed_id!(AuthorityId, "authority");
typed_id!(EnrollmentId, "enrollment");
typed_id!(EnrollmentNonce, "nonce");

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentAuthorityPublicIdentity {
    pub resource_space_id: ResourceSpaceId,
    pub authority_id: AuthorityId,
    pub key_algorithm: String,
    pub public_key: String,
    pub public_key_fingerprint: String,
}

impl EnrollmentAuthorityPublicIdentity {
    pub fn validate(&self) -> Result<(), EnrollmentError> {
        if self.key_algorithm != AUTHORITY_KEY_ALGORITHM {
            return Err(EnrollmentError::UnsupportedKeyAlgorithm);
        }
        let public_key = decode_key::<32>(&self.public_key)?;
        if fingerprint(&public_key) != self.public_key_fingerprint {
            return Err(EnrollmentError::FingerprintMismatch);
        }
        VerifyingKey::from_bytes(&public_key).map_err(|_| EnrollmentError::InvalidKeyMaterial)?;
        Ok(())
    }
}

pub struct EnrollmentAuthorityIdentity {
    resource_space_id: ResourceSpaceId,
    authority_id: AuthorityId,
    signing_key: SigningKey,
}

impl EnrollmentAuthorityIdentity {
    pub fn generate() -> Self {
        Self {
            resource_space_id: ResourceSpaceId::generate(),
            authority_id: AuthorityId::generate(),
            signing_key: SigningKey::generate(&mut OsRng),
        }
    }

    pub fn public_identity(&self) -> EnrollmentAuthorityPublicIdentity {
        let public_key = self.signing_key.verifying_key().to_bytes();
        EnrollmentAuthorityPublicIdentity {
            resource_space_id: self.resource_space_id.clone(),
            authority_id: self.authority_id.clone(),
            key_algorithm: AUTHORITY_KEY_ALGORITHM.into(),
            public_key: STANDARD_NO_PAD.encode(public_key),
            public_key_fingerprint: fingerprint(&public_key),
        }
    }

    pub fn create_grant(
        &self,
        node: &NodePublicIdentity,
    ) -> Result<EnrollmentGrant, EnrollmentError> {
        node.validate()
            .map_err(|_| EnrollmentError::InvalidNodeIdentity)?;
        let public = self.public_identity();
        let mut grant = EnrollmentGrant {
            domain_version: ENROLLMENT_DOMAIN_VERSION,
            enrollment_id: EnrollmentId::generate(),
            resource_space_id: public.resource_space_id,
            authority_id: public.authority_id,
            authority_public_key: public.public_key,
            authority_public_key_fingerprint: public.public_key_fingerprint,
            node_id: node.node_id.clone(),
            node_public_key: node.public_key.clone(),
            node_public_key_fingerprint: node.public_key_fingerprint.clone(),
            nonce: EnrollmentNonce::generate(),
            authority_signature: String::new(),
        };
        grant.authority_signature = STANDARD_NO_PAD.encode(
            self.signing_key
                .sign(&grant.canonical_unsigned_bytes())
                .to_bytes(),
        );
        Ok(grant)
    }
}

impl fmt::Debug for EnrollmentAuthorityIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnrollmentAuthorityIdentity")
            .field("public_identity", &self.public_identity())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentGrant {
    pub domain_version: u32,
    pub enrollment_id: EnrollmentId,
    pub resource_space_id: ResourceSpaceId,
    pub authority_id: AuthorityId,
    pub authority_public_key: String,
    pub authority_public_key_fingerprint: String,
    pub node_id: pros_identity::NodeId,
    pub node_public_key: String,
    pub node_public_key_fingerprint: String,
    pub nonce: EnrollmentNonce,
    pub authority_signature: String,
}

impl EnrollmentGrant {
    pub fn authority_public_identity(&self) -> EnrollmentAuthorityPublicIdentity {
        EnrollmentAuthorityPublicIdentity {
            resource_space_id: self.resource_space_id.clone(),
            authority_id: self.authority_id.clone(),
            key_algorithm: AUTHORITY_KEY_ALGORITHM.into(),
            public_key: self.authority_public_key.clone(),
            public_key_fingerprint: self.authority_public_key_fingerprint.clone(),
        }
    }

    pub fn node_public_identity(&self) -> Result<NodePublicIdentity, EnrollmentError> {
        NodePublicIdentity::try_new(
            self.node_id.clone(),
            pros_identity::KEY_ALGORITHM.into(),
            self.node_public_key.clone(),
            self.node_public_key_fingerprint.clone(),
        )
        .map_err(|_| EnrollmentError::InvalidNodeIdentity)
    }

    pub fn verify(&self, expected_node: &NodePublicIdentity) -> Result<(), EnrollmentError> {
        self.verify_internal()?;
        if self.node_id != expected_node.node_id
            || self.node_public_key != expected_node.public_key
            || self.node_public_key_fingerprint != expected_node.public_key_fingerprint
        {
            return Err(EnrollmentError::WrongNode);
        }
        expected_node
            .validate()
            .map_err(|_| EnrollmentError::InvalidNodeIdentity)
    }

    pub fn verify_from(
        &self,
        expected_authority: &EnrollmentAuthorityPublicIdentity,
        expected_node: &NodePublicIdentity,
    ) -> Result<(), EnrollmentError> {
        self.verify(expected_node)?;
        if &self.authority_public_identity() != expected_authority {
            return Err(EnrollmentError::WrongAuthority);
        }
        Ok(())
    }

    fn verify_internal(&self) -> Result<(), EnrollmentError> {
        if self.domain_version != ENROLLMENT_DOMAIN_VERSION {
            return Err(EnrollmentError::UnsupportedDomainVersion(
                self.domain_version,
            ));
        }
        let authority = self.authority_public_identity();
        authority.validate()?;
        self.node_public_identity()?;
        let public_key = decode_key::<32>(&authority.public_key)?;
        let verifying_key = VerifyingKey::from_bytes(&public_key)
            .map_err(|_| EnrollmentError::InvalidKeyMaterial)?;
        let signature = decode_key::<64>(&self.authority_signature)?;
        verifying_key
            .verify(
                &self.canonical_unsigned_bytes(),
                &Signature::from_bytes(&signature),
            )
            .map_err(|_| EnrollmentError::InvalidGrantSignature)
    }

    fn canonical_unsigned_bytes(&self) -> Vec<u8> {
        canonical(
            GRANT_DOMAIN,
            self.domain_version,
            &[
                self.enrollment_id.as_str(),
                self.resource_space_id.as_str(),
                self.authority_id.as_str(),
                &self.authority_public_key,
                &self.authority_public_key_fingerprint,
                self.node_id.as_str(),
                &self.node_public_key,
                &self.node_public_key_fingerprint,
                self.nonce.as_str(),
            ],
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentAcceptance {
    pub domain_version: u32,
    pub enrollment_id: EnrollmentId,
    pub resource_space_id: ResourceSpaceId,
    pub authority_id: AuthorityId,
    pub authority_public_key_fingerprint: String,
    pub node_id: pros_identity::NodeId,
    pub node_public_key_fingerprint: String,
    pub nonce: EnrollmentNonce,
    pub grant_signature: String,
    pub node_signature: String,
}

impl EnrollmentAcceptance {
    pub fn create(grant: &EnrollmentGrant, node: &NodeIdentity) -> Result<Self, EnrollmentError> {
        let public_node = node.public_identity();
        grant.verify(&public_node)?;
        let mut acceptance = Self {
            domain_version: ENROLLMENT_DOMAIN_VERSION,
            enrollment_id: grant.enrollment_id.clone(),
            resource_space_id: grant.resource_space_id.clone(),
            authority_id: grant.authority_id.clone(),
            authority_public_key_fingerprint: grant.authority_public_key_fingerprint.clone(),
            node_id: grant.node_id.clone(),
            node_public_key_fingerprint: grant.node_public_key_fingerprint.clone(),
            nonce: grant.nonce.clone(),
            grant_signature: grant.authority_signature.clone(),
            node_signature: String::new(),
        };
        acceptance.node_signature = node.sign_enrollment_acceptance(&acceptance.payload());
        Ok(acceptance)
    }

    pub fn verify(
        &self,
        grant: &EnrollmentGrant,
        expected_node: &NodePublicIdentity,
    ) -> Result<(), EnrollmentError> {
        if self.domain_version != ENROLLMENT_DOMAIN_VERSION {
            return Err(EnrollmentError::UnsupportedDomainVersion(
                self.domain_version,
            ));
        }
        if self.enrollment_id != grant.enrollment_id
            || self.resource_space_id != grant.resource_space_id
            || self.authority_id != grant.authority_id
            || self.authority_public_key_fingerprint != grant.authority_public_key_fingerprint
            || self.node_id != grant.node_id
            || self.node_public_key_fingerprint != grant.node_public_key_fingerprint
            || self.nonce != grant.nonce
            || self.grant_signature != grant.authority_signature
        {
            return Err(EnrollmentError::InconsistentAcceptance);
        }
        verify_enrollment_acceptance_signature(expected_node, &self.payload(), &self.node_signature)
            .map_err(|_| EnrollmentError::InvalidAcceptanceSignature)
    }

    fn payload(&self) -> EnrollmentAcceptancePayload {
        EnrollmentAcceptancePayload::new(EnrollmentAcceptanceFields {
            enrollment_id: self.enrollment_id.as_str(),
            resource_space_id: self.resource_space_id.as_str(),
            authority_id: self.authority_id.as_str(),
            authority_public_key_fingerprint: &self.authority_public_key_fingerprint,
            node_id: self.node_id.as_str(),
            node_public_key_fingerprint: &self.node_public_key_fingerprint,
            nonce: self.nonce.as_str(),
            grant_signature: &self.grant_signature,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentRecord {
    pub format_version: u32,
    pub grant: EnrollmentGrant,
    pub acceptance: EnrollmentAcceptance,
}

impl EnrollmentRecord {
    pub fn validate(&self, expected_node: &NodePublicIdentity) -> Result<(), EnrollmentError> {
        if self.format_version != ENROLLMENT_FORMAT_VERSION {
            return Err(EnrollmentError::UnsupportedFormatVersion(
                self.format_version,
            ));
        }
        self.grant.verify(expected_node)?;
        self.acceptance.verify(&self.grant, expected_node)
    }

    pub fn summary(&self) -> EnrollmentSummary {
        EnrollmentSummary {
            enrollment_id: self.grant.enrollment_id.clone(),
            resource_space_id: self.grant.resource_space_id.clone(),
            authority_id: self.grant.authority_id.clone(),
            authority_public_key_fingerprint: self.grant.authority_public_key_fingerprint.clone(),
            node_id: self.grant.node_id.clone(),
            node_public_key_fingerprint: self.grant.node_public_key_fingerprint.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentSummary {
    pub enrollment_id: EnrollmentId,
    pub resource_space_id: ResourceSpaceId,
    pub authority_id: AuthorityId,
    pub authority_public_key_fingerprint: String,
    pub node_id: pros_identity::NodeId,
    pub node_public_key_fingerprint: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EnrollmentStatus {
    Unenrolled,
    Enrolled { record: Box<EnrollmentRecord> },
}

impl EnrollmentStatus {
    pub fn summary(&self) -> Option<EnrollmentSummary> {
        match self {
            Self::Unenrolled => None,
            Self::Enrolled { record } => Some(record.summary()),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct AuthorityFile {
    format_version: u32,
    resource_space_id: ResourceSpaceId,
    authority_id: AuthorityId,
    key_algorithm: String,
    public_key: String,
    private_key: String,
}

impl AuthorityFile {
    fn from_identity(identity: &EnrollmentAuthorityIdentity) -> Self {
        let public = identity.public_identity();
        Self {
            format_version: ENROLLMENT_FORMAT_VERSION,
            resource_space_id: public.resource_space_id,
            authority_id: public.authority_id,
            key_algorithm: public.key_algorithm,
            public_key: public.public_key,
            private_key: STANDARD_NO_PAD.encode(identity.signing_key.to_bytes()),
        }
    }

    fn into_identity(self) -> Result<EnrollmentAuthorityIdentity, EnrollmentError> {
        if self.format_version != ENROLLMENT_FORMAT_VERSION {
            return Err(EnrollmentError::UnsupportedFormatVersion(
                self.format_version,
            ));
        }
        if self.key_algorithm != AUTHORITY_KEY_ALGORITHM {
            return Err(EnrollmentError::UnsupportedKeyAlgorithm);
        }
        let private_key = decode_key::<32>(&self.private_key)?;
        let public_key = decode_key::<32>(&self.public_key)?;
        let signing_key = SigningKey::from_bytes(&private_key);
        if signing_key.verifying_key().to_bytes() != public_key {
            return Err(EnrollmentError::InvalidKeyMaterial);
        }
        Ok(EnrollmentAuthorityIdentity {
            resource_space_id: self.resource_space_id,
            authority_id: self.authority_id,
            signing_key,
        })
    }
}

#[derive(Clone, Debug)]
pub struct FileEnrollmentAuthorityStore {
    path: PathBuf,
}

impl FileEnrollmentAuthorityStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn default_path() -> Result<PathBuf, EnrollmentError> {
        let base = BaseDirs::new().ok_or(EnrollmentError::ApplicationDataUnavailable)?;
        Ok(base
            .data_local_dir()
            .join("Personal Resource OS")
            .join("control")
            .join("enrollment")
            .join("authority.json"))
    }

    pub fn at_default_path() -> Result<Self, EnrollmentError> {
        Self::default_path().map(Self::new)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load_or_create(&self) -> Result<EnrollmentAuthorityIdentity, EnrollmentError> {
        if path_exists(&self.path)? {
            return self.load_existing();
        }
        let authority = EnrollmentAuthorityIdentity::generate();
        let file = AuthorityFile::from_identity(&authority);
        match publish_new_json(&self.path, &file)? {
            PublishOutcome::Created => Ok(authority),
            PublishOutcome::Existing => self.load_existing(),
        }
    }

    fn load_existing(&self) -> Result<EnrollmentAuthorityIdentity, EnrollmentError> {
        load_json::<AuthorityFile>(&self.path)?.into_identity()
    }
}

#[derive(Clone, Debug)]
pub struct FileEnrollmentRecordStore {
    path: PathBuf,
}

impl FileEnrollmentRecordStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn default_path() -> Result<PathBuf, EnrollmentError> {
        let base = BaseDirs::new().ok_or(EnrollmentError::ApplicationDataUnavailable)?;
        Ok(base
            .data_local_dir()
            .join("Personal Resource OS")
            .join("agent")
            .join("enrollment")
            .join("enrollment-record.json"))
    }

    pub fn at_default_path() -> Result<Self, EnrollmentError> {
        Self::default_path().map(Self::new)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn status(
        &self,
        expected_node: &NodePublicIdentity,
    ) -> Result<EnrollmentStatus, EnrollmentError> {
        if !path_exists(&self.path)? {
            return Ok(EnrollmentStatus::Unenrolled);
        }
        let record = self.load_existing(expected_node)?;
        Ok(EnrollmentStatus::Enrolled {
            record: Box::new(record),
        })
    }

    pub fn enroll(
        &self,
        grant: EnrollmentGrant,
        node: &NodeIdentity,
    ) -> Result<EnrollmentRecord, EnrollmentError> {
        let public_node = node.public_identity();
        grant.verify(&public_node)?;
        if path_exists(&self.path)? {
            return self.resolve_existing(&grant, &public_node);
        }
        let acceptance = EnrollmentAcceptance::create(&grant, node)?;
        let record = EnrollmentRecord {
            format_version: ENROLLMENT_FORMAT_VERSION,
            grant,
            acceptance,
        };
        record.validate(&public_node)?;
        match publish_new_json(&self.path, &record)? {
            PublishOutcome::Created => Ok(record),
            PublishOutcome::Existing => self.resolve_existing(&record.grant, &public_node),
        }
    }

    fn resolve_existing(
        &self,
        incoming: &EnrollmentGrant,
        expected_node: &NodePublicIdentity,
    ) -> Result<EnrollmentRecord, EnrollmentError> {
        let existing = self.load_existing(expected_node)?;
        if existing.grant.resource_space_id == incoming.resource_space_id
            && existing.grant.authority_id == incoming.authority_id
            && existing.grant.authority_public_key == incoming.authority_public_key
        {
            Ok(existing)
        } else {
            Err(EnrollmentError::EnrollmentConflict)
        }
    }

    fn load_existing(
        &self,
        expected_node: &NodePublicIdentity,
    ) -> Result<EnrollmentRecord, EnrollmentError> {
        let record = load_json::<EnrollmentRecord>(&self.path)?;
        record.validate(expected_node)?;
        Ok(record)
    }
}

#[derive(Debug)]
pub enum EnrollmentError {
    ApplicationDataUnavailable,
    InvalidIdentifier {
        kind: &'static str,
    },
    UnsupportedFormatVersion(u32),
    UnsupportedDomainVersion(u32),
    UnsupportedKeyAlgorithm,
    InvalidKeyMaterial,
    FingerprintMismatch,
    InvalidNodeIdentity,
    WrongNode,
    WrongAuthority,
    InvalidGrantSignature,
    InconsistentAcceptance,
    InvalidAcceptanceSignature,
    EnrollmentConflict,
    InvalidFileType(PathBuf),
    MalformedFile {
        path: PathBuf,
        reason: String,
    },
    Io {
        operation: &'static str,
        path: PathBuf,
        source: io::Error,
    },
}

impl fmt::Display for EnrollmentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApplicationDataUnavailable => {
                formatter.write_str("per-user application data directory is unavailable")
            }
            Self::InvalidIdentifier { kind } => write!(formatter, "invalid {kind}"),
            Self::UnsupportedFormatVersion(version) => write!(
                formatter,
                "unsupported enrollment file format version {version}"
            ),
            Self::UnsupportedDomainVersion(version) => {
                write!(formatter, "unsupported enrollment domain version {version}")
            }
            Self::UnsupportedKeyAlgorithm => {
                formatter.write_str("unsupported enrollment key algorithm")
            }
            Self::InvalidKeyMaterial => formatter.write_str("invalid enrollment key material"),
            Self::FingerprintMismatch => {
                formatter.write_str("enrollment public-key fingerprint does not match")
            }
            Self::InvalidNodeIdentity => formatter.write_str("invalid Node public identity"),
            Self::WrongNode => {
                formatter.write_str("enrollment grant targets a different Node identity")
            }
            Self::WrongAuthority => {
                formatter.write_str("enrollment grant was issued by a different authority")
            }
            Self::InvalidGrantSignature => {
                formatter.write_str("invalid enrollment grant signature")
            }
            Self::InconsistentAcceptance => {
                formatter.write_str("enrollment acceptance does not match its grant")
            }
            Self::InvalidAcceptanceSignature => {
                formatter.write_str("invalid Node enrollment acceptance signature")
            }
            Self::EnrollmentConflict => formatter
                .write_str("Node is already enrolled with a different resource space or authority"),
            Self::InvalidFileType(path) => write!(
                formatter,
                "enrollment path is not a regular file: {}",
                path.display()
            ),
            Self::MalformedFile { path, reason } => write!(
                formatter,
                "enrollment file {} is malformed: {reason}",
                path.display()
            ),
            Self::Io {
                operation,
                path,
                source,
            } => write!(
                formatter,
                "could not {operation} {}: {source}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for EnrollmentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

fn fingerprint(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    let mut encoded = String::with_capacity(7 + digest.len() * 2);
    encoded.push_str("sha256:");
    for byte in digest {
        write!(&mut encoded, "{byte:02x}").expect("writing to a String cannot fail");
    }
    encoded
}

fn decode_key<const N: usize>(value: &str) -> Result<[u8; N], EnrollmentError> {
    STANDARD_NO_PAD
        .decode(value)
        .map_err(|_| EnrollmentError::InvalidKeyMaterial)?
        .try_into()
        .map_err(|_| EnrollmentError::InvalidKeyMaterial)
}

fn canonical(domain: &[u8], version: u32, fields: &[&str]) -> Vec<u8> {
    let mut bytes = domain.to_vec();
    bytes.extend_from_slice(&version.to_be_bytes());
    for field in fields {
        let value = field.as_bytes();
        let length = u32::try_from(value.len()).expect("enrollment field length exceeds u32");
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(value);
    }
    bytes
}

fn path_exists(path: &Path) -> Result<bool, EnrollmentError> {
    path.try_exists()
        .map_err(|source| io_error("check enrollment path", path, source))
}

fn load_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, EnrollmentError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|source| io_error("inspect enrollment file", path, source))?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(EnrollmentError::InvalidFileType(path.to_owned()));
    }
    let bytes = fs::read(path).map_err(|source| io_error("read enrollment file", path, source))?;
    serde_json::from_slice(&bytes).map_err(|error| EnrollmentError::MalformedFile {
        path: path.to_owned(),
        reason: error.to_string(),
    })
}

enum PublishOutcome {
    Created,
    Existing,
}

fn publish_new_json<T: Serialize>(
    path: &Path,
    value: &T,
) -> Result<PublishOutcome, EnrollmentError> {
    let parent = path.parent().ok_or_else(|| {
        io_error(
            "resolve enrollment parent",
            path,
            io::Error::new(io::ErrorKind::InvalidInput, "enrollment path has no parent"),
        )
    })?;
    fs::create_dir_all(parent)
        .map_err(|source| io_error("create enrollment directory", parent, source))?;
    restrict_directory_permissions(parent)?;
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("enrollment.json");
    let staging = path.with_file_name(format!(".{file_name}.creating-{}", Uuid::new_v4()));
    let mut file = create_private_file(&staging)
        .map_err(|source| io_error("create enrollment staging file", &staging, source))?;
    let guard = CreationGuard(staging.clone());
    let encoded =
        serde_json::to_vec_pretty(value).map_err(|error| EnrollmentError::MalformedFile {
            path: staging.clone(),
            reason: error.to_string(),
        })?;
    file.write_all(&encoded)
        .and_then(|()| file.write_all(b"\n"))
        .map_err(|source| io_error("write enrollment staging file", &staging, source))?;
    file.sync_all()
        .map_err(|source| io_error("synchronize enrollment staging file", &staging, source))?;
    drop(file);
    let result = match fs::hard_link(&staging, path) {
        Ok(()) => {
            sync_parent_directory(parent)?;
            PublishOutcome::Created
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => PublishOutcome::Existing,
        Err(source) => return Err(io_error("atomically publish enrollment file", path, source)),
    };
    drop(guard);
    Ok(result)
}

struct CreationGuard(PathBuf);
impl Drop for CreationGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(unix)]
fn restrict_directory_permissions(path: &Path) -> Result<(), EnrollmentError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|source| io_error("restrict enrollment directory permissions", path, source))
}
#[cfg(not(unix))]
fn restrict_directory_permissions(_path: &Path) -> Result<(), EnrollmentError> {
    Ok(())
}

#[cfg(unix)]
fn sync_parent_directory(path: &Path) -> Result<(), EnrollmentError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| io_error("synchronize enrollment directory", path, source))
}
#[cfg(not(unix))]
fn sync_parent_directory(_path: &Path) -> Result<(), EnrollmentError> {
    Ok(())
}

fn io_error(operation: &'static str, path: &Path, source: io::Error) -> EnrollmentError {
    EnrollmentError::Io {
        operation,
        path: path.to_owned(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDirectory(PathBuf);
    impl TestDirectory {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("pros-enrollment-test-{}", Uuid::new_v4()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn setup() -> (EnrollmentAuthorityIdentity, NodeIdentity, EnrollmentGrant) {
        let authority = EnrollmentAuthorityIdentity::generate();
        let node = NodeIdentity::generate();
        let grant = authority.create_grant(&node.public_identity()).unwrap();
        (authority, node, grant)
    }

    #[test]
    fn typed_ids_are_valid_and_distinct() {
        let spaces = [ResourceSpaceId::generate(), ResourceSpaceId::generate()];
        assert_ne!(spaces[0], spaces[1]);
        assert_eq!(
            ResourceSpaceId::from_str(spaces[0].as_str()).unwrap(),
            spaces[0]
        );
        assert!(AuthorityId::from_str(AuthorityId::generate().as_str()).is_ok());
        assert!(EnrollmentId::from_str(EnrollmentId::generate().as_str()).is_ok());
    }

    #[test]
    fn authority_persists_without_overwrite() {
        let directory = TestDirectory::new();
        let path = directory.0.join("authority.json");
        let store = FileEnrollmentAuthorityStore::new(&path);
        let first = store.load_or_create().unwrap().public_identity();
        let bytes = fs::read(&path).unwrap();
        let second = store.load_or_create().unwrap().public_identity();
        assert_eq!(first, second);
        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn malformed_truncated_and_unsupported_authority_files_fail() {
        for data in [b"broken".as_slice(), br#"{"format_version":1"#] {
            let directory = TestDirectory::new();
            let path = directory.0.join("authority.json");
            fs::write(&path, data).unwrap();
            assert!(matches!(
                FileEnrollmentAuthorityStore::new(path).load_or_create(),
                Err(EnrollmentError::MalformedFile { .. })
            ));
        }
        let directory = TestDirectory::new();
        let path = directory.0.join("authority.json");
        let authority = EnrollmentAuthorityIdentity::generate();
        let mut value = serde_json::to_value(AuthorityFile::from_identity(&authority)).unwrap();
        value["format_version"] = 2.into();
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(matches!(
            FileEnrollmentAuthorityStore::new(path).load_or_create(),
            Err(EnrollmentError::UnsupportedFormatVersion(2))
        ));
    }

    #[test]
    fn corrupted_authority_key_fails_without_regeneration() {
        let directory = TestDirectory::new();
        let path = directory.0.join("authority.json");
        let store = FileEnrollmentAuthorityStore::new(&path);
        store.load_or_create().unwrap();
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        value["private_key"] = "invalid".into();
        let bytes = serde_json::to_vec(&value).unwrap();
        fs::write(&path, &bytes).unwrap();
        assert!(matches!(
            store.load_or_create(),
            Err(EnrollmentError::InvalidKeyMaterial)
        ));
        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn authority_private_key_is_absent_from_public_and_debug_forms() {
        let authority = EnrollmentAuthorityIdentity::generate();
        let secret = STANDARD_NO_PAD.encode(authority.signing_key.to_bytes());
        let public = serde_json::to_string(&authority.public_identity()).unwrap();
        let debug = format!("{authority:?}");
        assert!(!public.contains(&secret));
        assert!(!debug.contains(&secret));
        assert!(!public.contains("private"));
    }

    #[test]
    fn valid_grant_verifies_and_wrong_authority_fails() {
        let (authority, node, grant) = setup();
        grant
            .verify_from(&authority.public_identity(), &node.public_identity())
            .unwrap();
        let other = EnrollmentAuthorityIdentity::generate();
        assert!(matches!(
            grant.verify_from(&other.public_identity(), &node.public_identity()),
            Err(EnrollmentError::WrongAuthority)
        ));
        let mut wrong_embedded_key = grant.clone();
        let other_public = other.public_identity();
        wrong_embedded_key.authority_public_key = other_public.public_key;
        wrong_embedded_key.authority_public_key_fingerprint = other_public.public_key_fingerprint;
        assert!(wrong_embedded_key.verify(&node.public_identity()).is_err());
    }

    #[test]
    fn modifying_any_signed_grant_identity_field_invalidates_signature() {
        let (_authority, node, grant) = setup();
        let mut variants = Vec::new();
        let mut changed = grant.clone();
        changed.node_id = NodeIdentity::generate().public_identity().node_id;
        variants.push(changed);
        let mut changed = grant.clone();
        changed.resource_space_id = ResourceSpaceId::generate();
        variants.push(changed);
        let mut changed = grant.clone();
        changed.authority_id = AuthorityId::generate();
        variants.push(changed);
        let mut changed = grant.clone();
        changed.enrollment_id = EnrollmentId::generate();
        variants.push(changed);
        let mut changed = grant.clone();
        changed.nonce = EnrollmentNonce::generate();
        variants.push(changed);
        for changed in variants {
            assert!(changed.verify(&node.public_identity()).is_err());
        }
    }

    #[test]
    fn valid_acceptance_verifies_and_tampering_or_wrong_node_fails() {
        let (_authority, node, grant) = setup();
        let acceptance = EnrollmentAcceptance::create(&grant, &node).unwrap();
        acceptance.verify(&grant, &node.public_identity()).unwrap();
        let mut tampered = acceptance.clone();
        let replacement = if tampered.node_signature.starts_with('A') {
            "B"
        } else {
            "A"
        };
        tampered.node_signature.replace_range(..1, replacement);
        assert!(matches!(
            tampered.verify(&grant, &node.public_identity()),
            Err(EnrollmentError::InvalidAcceptanceSignature)
        ));
        assert!(acceptance
            .verify(&grant, &NodeIdentity::generate().public_identity())
            .is_err());
    }

    #[test]
    fn record_persists_reloads_and_same_authority_is_idempotent() {
        let (authority, node, grant) = setup();
        let directory = TestDirectory::new();
        let path = directory.0.join("record.json");
        let store = FileEnrollmentRecordStore::new(&path);
        let first = store.enroll(grant, &node).unwrap();
        let bytes = fs::read(&path).unwrap();
        let second_grant = authority.create_grant(&node.public_identity()).unwrap();
        let second = store.enroll(second_grant, &node).unwrap();
        assert_eq!(first, second);
        assert_eq!(fs::read(path).unwrap(), bytes);
        assert_eq!(
            store.status(&node.public_identity()).unwrap(),
            EnrollmentStatus::Enrolled {
                record: Box::new(first)
            }
        );
    }

    #[test]
    fn different_authority_cannot_replace_existing_record() {
        let (_authority, node, grant) = setup();
        let directory = TestDirectory::new();
        let path = directory.0.join("record.json");
        let store = FileEnrollmentRecordStore::new(&path);
        store.enroll(grant, &node).unwrap();
        let before = fs::read(&path).unwrap();
        let other = EnrollmentAuthorityIdentity::generate()
            .create_grant(&node.public_identity())
            .unwrap();
        assert!(matches!(
            store.enroll(other, &node),
            Err(EnrollmentError::EnrollmentConflict)
        ));
        assert_eq!(fs::read(path).unwrap(), before);
    }

    #[test]
    fn corrupt_record_and_wrong_node_fail_without_regeneration() {
        let directory = TestDirectory::new();
        let path = directory.0.join("record.json");
        fs::write(&path, b"corrupt").unwrap();
        let before = fs::read(&path).unwrap();
        assert!(FileEnrollmentRecordStore::new(&path)
            .status(&NodeIdentity::generate().public_identity())
            .is_err());
        assert_eq!(fs::read(&path).unwrap(), before);

        let directory = TestDirectory::new();
        let path = directory.0.join("record.json");
        let (_authority, node, grant) = setup();
        let store = FileEnrollmentRecordStore::new(&path);
        store.enroll(grant, &node).unwrap();
        assert!(store
            .status(&NodeIdentity::generate().public_identity())
            .is_err());
    }

    #[test]
    fn invalid_grant_and_acceptance_are_rejected() {
        let (_authority, node, mut grant) = setup();
        let replacement = if grant.authority_signature.starts_with('A') {
            "B"
        } else {
            "A"
        };
        grant.authority_signature.replace_range(..1, replacement);
        let directory = TestDirectory::new();
        assert!(
            FileEnrollmentRecordStore::new(directory.0.join("record.json"))
                .enroll(grant, &node)
                .is_err()
        );

        let (_authority, node, grant) = setup();
        let mut record = EnrollmentRecord {
            format_version: ENROLLMENT_FORMAT_VERSION,
            acceptance: EnrollmentAcceptance::create(&grant, &node).unwrap(),
            grant,
        };
        let replacement = if record.acceptance.node_signature.starts_with('A') {
            "B"
        } else {
            "A"
        };
        record
            .acceptance
            .node_signature
            .replace_range(..1, replacement);
        assert!(record.validate(&node.public_identity()).is_err());
    }
}
