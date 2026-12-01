//! Persistent, machine-independent node identity primitives.

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use directories::BaseDirs;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::thread;
use std::time::Duration;
use uuid::{Uuid, Variant, Version};

pub const IDENTITY_FORMAT_VERSION: u32 = 1;
pub const KEY_ALGORITHM: &str = "ed25519";
const CREATION_WAIT_ATTEMPTS: usize = 200;
const CREATION_WAIT_INTERVAL: Duration = Duration::from_millis(5);

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct NodeId(String);

impl NodeId {
    pub fn generate() -> Self {
        Self(format!("node:{}", Uuid::new_v4().hyphenated()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for NodeId {
    type Err = NodeIdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let Some(uuid_text) = value.strip_prefix("node:") else {
            return Err(NodeIdError);
        };
        let uuid = Uuid::parse_str(uuid_text).map_err(|_| NodeIdError)?;
        if uuid.get_variant() != Variant::RFC4122 || uuid.get_version() != Some(Version::Random) {
            return Err(NodeIdError);
        }
        Ok(Self(format!("node:{}", uuid.hyphenated())))
    }
}

impl<'de> Deserialize<'de> for NodeId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_str(&value).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeIdError;

impl fmt::Display for NodeIdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("NodeId must be a node:-prefixed RFC 4122 UUIDv4")
    }
}

impl std::error::Error for NodeIdError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePublicIdentity {
    pub node_id: NodeId,
    pub key_algorithm: String,
    pub public_key: String,
    pub public_key_fingerprint: String,
}

impl NodePublicIdentity {
    pub fn try_new(
        node_id: NodeId,
        key_algorithm: String,
        public_key: String,
        public_key_fingerprint: String,
    ) -> Result<Self, PublicIdentityError> {
        let identity = Self {
            node_id,
            key_algorithm,
            public_key,
            public_key_fingerprint,
        };
        identity.validate()?;
        Ok(identity)
    }

    pub fn validate(&self) -> Result<(), PublicIdentityError> {
        if self.key_algorithm != KEY_ALGORITHM {
            return Err(PublicIdentityError::UnsupportedKeyAlgorithm);
        }
        let public_key = decode_public_key(&self.public_key)?;
        if fingerprint(&public_key) != self.public_key_fingerprint {
            return Err(PublicIdentityError::FingerprintMismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicIdentityError {
    UnsupportedKeyAlgorithm,
    InvalidPublicKey,
    FingerprintMismatch,
}

impl fmt::Display for PublicIdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedKeyAlgorithm => formatter.write_str("unsupported node key algorithm"),
            Self::InvalidPublicKey => formatter.write_str("invalid node public key"),
            Self::FingerprintMismatch => {
                formatter.write_str("node public key fingerprint does not match")
            }
        }
    }
}

impl std::error::Error for PublicIdentityError {}

pub struct NodeIdentity {
    node_id: NodeId,
    signing_key: SigningKey,
}

impl NodeIdentity {
    pub fn generate() -> Self {
        let node_id = NodeId::generate();
        let signing_key = SigningKey::generate(&mut OsRng);
        Self {
            node_id,
            signing_key,
        }
    }

    pub fn node_id(&self) -> &NodeId {
        &self.node_id
    }

    pub fn public_identity(&self) -> NodePublicIdentity {
        let public_bytes = self.signing_key.verifying_key().to_bytes();
        NodePublicIdentity {
            node_id: self.node_id.clone(),
            key_algorithm: KEY_ALGORITHM.into(),
            public_key: STANDARD_NO_PAD.encode(public_bytes),
            public_key_fingerprint: fingerprint(&public_bytes),
        }
    }

    pub fn sign_enrollment_acceptance(&self, payload: &EnrollmentAcceptancePayload) -> String {
        STANDARD_NO_PAD.encode(self.signing_key.sign(&payload.bytes).to_bytes())
    }

    pub fn sign_pairing_node_proof(&self, payload: &PairingNodeProofPayload) -> String {
        STANDARD_NO_PAD.encode(self.signing_key.sign(&payload.bytes).to_bytes())
    }
}

impl fmt::Debug for NodeIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NodeIdentity")
            .field("public_identity", &self.public_identity())
            .finish_non_exhaustive()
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

fn decode_public_key(value: &str) -> Result<[u8; 32], PublicIdentityError> {
    STANDARD_NO_PAD
        .decode(value)
        .map_err(|_| PublicIdentityError::InvalidPublicKey)?
        .try_into()
        .map_err(|_| PublicIdentityError::InvalidPublicKey)
}

pub struct EnrollmentAcceptanceFields<'a> {
    pub enrollment_id: &'a str,
    pub resource_space_id: &'a str,
    pub authority_id: &'a str,
    pub authority_public_key_fingerprint: &'a str,
    pub node_id: &'a str,
    pub node_public_key_fingerprint: &'a str,
    pub nonce: &'a str,
    pub grant_signature: &'a str,
}

pub struct EnrollmentAcceptancePayload {
    bytes: Vec<u8>,
}

impl EnrollmentAcceptancePayload {
    pub fn new(fields: EnrollmentAcceptanceFields<'_>) -> Self {
        let mut bytes = b"PROS:ENROLLMENT:ACCEPTANCE:V1\0".to_vec();
        bytes.extend_from_slice(&1_u32.to_be_bytes());
        for field in [
            fields.enrollment_id,
            fields.resource_space_id,
            fields.authority_id,
            fields.authority_public_key_fingerprint,
            fields.node_id,
            fields.node_public_key_fingerprint,
            fields.nonce,
            fields.grant_signature,
        ] {
            let field_bytes = field.as_bytes();
            let length = u32::try_from(field_bytes.len())
                .expect("enrollment acceptance field length exceeds u32");
            bytes.extend_from_slice(&length.to_be_bytes());
            bytes.extend_from_slice(field_bytes);
        }
        Self { bytes }
    }
}

pub fn verify_enrollment_acceptance_signature(
    public_identity: &NodePublicIdentity,
    payload: &EnrollmentAcceptancePayload,
    signature: &str,
) -> Result<(), EnrollmentSignatureError> {
    public_identity
        .validate()
        .map_err(|_| EnrollmentSignatureError)?;
    let public_key =
        decode_public_key(&public_identity.public_key).map_err(|_| EnrollmentSignatureError)?;
    let verifying_key =
        VerifyingKey::from_bytes(&public_key).map_err(|_| EnrollmentSignatureError)?;
    let signature_bytes: [u8; 64] = STANDARD_NO_PAD
        .decode(signature)
        .map_err(|_| EnrollmentSignatureError)?
        .try_into()
        .map_err(|_| EnrollmentSignatureError)?;
    verifying_key
        .verify(&payload.bytes, &Signature::from_bytes(&signature_bytes))
        .map_err(|_| EnrollmentSignatureError)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnrollmentSignatureError;

impl fmt::Display for EnrollmentSignatureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid node enrollment acceptance signature")
    }
}

impl std::error::Error for EnrollmentSignatureError {}

pub struct PairingNodeProofPayload {
    bytes: Vec<u8>,
}

impl PairingNodeProofPayload {
    pub fn from_transcript_hash(transcript_hash: [u8; 32]) -> Self {
        let mut bytes = b"PROS:PAIRING:NODE-PROOF:V1\0".to_vec();
        bytes.extend_from_slice(&1_u32.to_be_bytes());
        bytes.extend_from_slice(&32_u32.to_be_bytes());
        bytes.extend_from_slice(&transcript_hash);
        Self { bytes }
    }
}

pub fn verify_pairing_node_proof_signature(
    public_identity: &NodePublicIdentity,
    payload: &PairingNodeProofPayload,
    signature: &str,
) -> Result<(), PairingNodeProofError> {
    public_identity
        .validate()
        .map_err(|_| PairingNodeProofError)?;
    let public_key =
        decode_public_key(&public_identity.public_key).map_err(|_| PairingNodeProofError)?;
    let verifying_key = VerifyingKey::from_bytes(&public_key).map_err(|_| PairingNodeProofError)?;
    let signature_bytes: [u8; 64] = STANDARD_NO_PAD
        .decode(signature)
        .map_err(|_| PairingNodeProofError)?
        .try_into()
        .map_err(|_| PairingNodeProofError)?;
    verifying_key
        .verify(&payload.bytes, &Signature::from_bytes(&signature_bytes))
        .map_err(|_| PairingNodeProofError)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairingNodeProofError;

impl fmt::Display for PairingNodeProofError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid Node pairing proof signature")
    }
}

impl std::error::Error for PairingNodeProofError {}

#[derive(Serialize, Deserialize)]
struct IdentityFile {
    format_version: u32,
    node_id: String,
    key_algorithm: String,
    public_key: String,
    private_key: String,
}

impl IdentityFile {
    fn from_identity(identity: &NodeIdentity) -> Self {
        let public = identity.public_identity();
        Self {
            format_version: IDENTITY_FORMAT_VERSION,
            node_id: identity.node_id.to_string(),
            key_algorithm: KEY_ALGORITHM.into(),
            public_key: public.public_key,
            private_key: STANDARD_NO_PAD.encode(identity.signing_key.to_bytes()),
        }
    }

    fn into_identity(self, path: &Path) -> Result<NodeIdentity, IdentityError> {
        if self.format_version != IDENTITY_FORMAT_VERSION {
            return Err(IdentityError::UnsupportedFormatVersion {
                path: path.to_owned(),
                found: self.format_version,
            });
        }
        let node_id =
            NodeId::from_str(&self.node_id).map_err(|_| IdentityError::InvalidNodeId {
                path: path.to_owned(),
            })?;
        if self.key_algorithm != KEY_ALGORITHM {
            return Err(IdentityError::UnsupportedKeyAlgorithm {
                path: path.to_owned(),
                found: self.key_algorithm,
            });
        }
        let private_key = decode_key(&self.private_key, "private", path)?;
        let public_key = decode_key(&self.public_key, "public", path)?;
        let signing_key = SigningKey::from_bytes(&private_key);
        if signing_key.verifying_key().to_bytes() != public_key {
            return Err(IdentityError::InconsistentKeyMaterial {
                path: path.to_owned(),
            });
        }
        Ok(NodeIdentity {
            node_id,
            signing_key,
        })
    }
}

fn decode_key(value: &str, kind: &'static str, path: &Path) -> Result<[u8; 32], IdentityError> {
    let bytes = STANDARD_NO_PAD
        .decode(value)
        .map_err(|_| IdentityError::InvalidKeyMaterial {
            path: path.to_owned(),
            kind,
        })?;
    bytes
        .try_into()
        .map_err(|_| IdentityError::InvalidKeyMaterial {
            path: path.to_owned(),
            kind,
        })
}

#[derive(Debug)]
pub enum IdentityError {
    ApplicationDataUnavailable,
    Io {
        operation: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    InvalidFileType {
        path: PathBuf,
    },
    MalformedFile {
        path: PathBuf,
        reason: String,
    },
    UnsupportedFormatVersion {
        path: PathBuf,
        found: u32,
    },
    InvalidNodeId {
        path: PathBuf,
    },
    UnsupportedKeyAlgorithm {
        path: PathBuf,
        found: String,
    },
    InvalidKeyMaterial {
        path: PathBuf,
        kind: &'static str,
    },
    InconsistentKeyMaterial {
        path: PathBuf,
    },
    CreationInProgress {
        path: PathBuf,
    },
}

impl fmt::Display for IdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApplicationDataUnavailable => {
                formatter.write_str("per-user application data directory is unavailable")
            }
            Self::Io {
                operation,
                path,
                source,
            } => write!(
                formatter,
                "could not {operation} {}: {source}",
                path.display()
            ),
            Self::InvalidFileType { path } => write!(
                formatter,
                "identity path is not a regular file: {}",
                path.display()
            ),
            Self::MalformedFile { path, reason } => {
                write!(
                    formatter,
                    "identity file {} is malformed: {reason}",
                    path.display()
                )
            }
            Self::UnsupportedFormatVersion { path, found } => write!(
                formatter,
                "identity file {} has unsupported format version {found}",
                path.display()
            ),
            Self::InvalidNodeId { path } => {
                write!(
                    formatter,
                    "identity file {} has an invalid NodeId",
                    path.display()
                )
            }
            Self::UnsupportedKeyAlgorithm { path, found } => write!(
                formatter,
                "identity file {} uses unsupported key algorithm {found}",
                path.display()
            ),
            Self::InvalidKeyMaterial { path, kind } => write!(
                formatter,
                "identity file {} has invalid {kind} key material",
                path.display()
            ),
            Self::InconsistentKeyMaterial { path } => write!(
                formatter,
                "identity file {} contains inconsistent public/private key material",
                path.display()
            ),
            Self::CreationInProgress { path } => write!(
                formatter,
                "identity creation did not complete at {}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for IdentityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

fn io_error(operation: &'static str, path: &Path, source: io::Error) -> IdentityError {
    IdentityError::Io {
        operation,
        path: path.to_owned(),
        source,
    }
}

#[derive(Clone, Debug)]
pub struct FileIdentityStore {
    path: PathBuf,
}

impl FileIdentityStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn default_path() -> Result<PathBuf, IdentityError> {
        let base = BaseDirs::new().ok_or(IdentityError::ApplicationDataUnavailable)?;
        Ok(base
            .data_local_dir()
            .join("Personal Resource OS")
            .join("agent")
            .join("identity")
            .join("node-identity.json"))
    }

    pub fn at_default_path() -> Result<Self, IdentityError> {
        Self::default_path().map(Self::new)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load_or_create(&self) -> Result<NodeIdentity, IdentityError> {
        if self
            .path
            .try_exists()
            .map_err(|error| io_error("check identity path", &self.path, error))?
        {
            return self.load_existing();
        }

        let parent = self.path.parent().ok_or_else(|| {
            io_error(
                "resolve identity parent",
                &self.path,
                io::Error::new(io::ErrorKind::InvalidInput, "identity path has no parent"),
            )
        })?;
        fs::create_dir_all(parent)
            .map_err(|error| io_error("create identity directory", parent, error))?;
        restrict_directory_permissions(parent)?;

        let creation_path = self.creation_path();
        let mut creation_file = match create_private_file(&creation_path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return self.wait_for_concurrent_creation();
            }
            Err(error) => {
                return Err(io_error(
                    "create identity staging file",
                    &creation_path,
                    error,
                ));
            }
        };
        let guard = CreationGuard::new(creation_path.clone());

        if self
            .path
            .try_exists()
            .map_err(|error| io_error("recheck identity path", &self.path, error))?
        {
            drop(creation_file);
            guard.remove()?;
            return self.load_existing();
        }

        let identity = NodeIdentity::generate();
        let encoded = serde_json::to_vec_pretty(&IdentityFile::from_identity(&identity)).map_err(
            |error| IdentityError::MalformedFile {
                path: creation_path.clone(),
                reason: error.to_string(),
            },
        )?;
        creation_file
            .write_all(&encoded)
            .and_then(|()| creation_file.write_all(b"\n"))
            .map_err(|error| io_error("write identity staging file", &creation_path, error))?;
        creation_file.sync_all().map_err(|error| {
            io_error("synchronize identity staging file", &creation_path, error)
        })?;
        drop(creation_file);

        match fs::hard_link(&creation_path, &self.path) {
            Ok(()) => {
                sync_parent_directory(parent)?;
                guard.remove()?;
                Ok(identity)
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                guard.remove()?;
                self.load_existing()
            }
            Err(error) => Err(io_error(
                "atomically publish identity file",
                &self.path,
                error,
            )),
        }
    }

    fn load_existing(&self) -> Result<NodeIdentity, IdentityError> {
        let metadata = fs::symlink_metadata(&self.path)
            .map_err(|error| io_error("inspect identity file", &self.path, error))?;
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
            return Err(IdentityError::InvalidFileType {
                path: self.path.clone(),
            });
        }
        let bytes = fs::read(&self.path)
            .map_err(|error| io_error("read identity file", &self.path, error))?;
        let file: IdentityFile =
            serde_json::from_slice(&bytes).map_err(|error| IdentityError::MalformedFile {
                path: self.path.clone(),
                reason: error.to_string(),
            })?;
        file.into_identity(&self.path)
    }

    fn wait_for_concurrent_creation(&self) -> Result<NodeIdentity, IdentityError> {
        for _ in 0..CREATION_WAIT_ATTEMPTS {
            if self.path.try_exists().map_err(|error| {
                io_error("check concurrent identity creation", &self.path, error)
            })? {
                return self.load_existing();
            }
            thread::sleep(CREATION_WAIT_INTERVAL);
        }
        Err(IdentityError::CreationInProgress {
            path: self.path.clone(),
        })
    }

    fn creation_path(&self) -> PathBuf {
        let file_name = self
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("node-identity.json");
        self.path.with_file_name(format!(".{file_name}.creating"))
    }
}

struct CreationGuard {
    path: PathBuf,
    active: bool,
}

impl CreationGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn remove(mut self) -> Result<(), IdentityError> {
        fs::remove_file(&self.path)
            .map_err(|error| io_error("remove identity staging file", &self.path, error))?;
        self.active = false;
        Ok(())
    }
}

impl Drop for CreationGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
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
fn restrict_directory_permissions(path: &Path) -> Result<(), IdentityError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|error| io_error("restrict identity directory permissions", path, error))
}

#[cfg(not(unix))]
fn restrict_directory_permissions(_path: &Path) -> Result<(), IdentityError> {
    Ok(())
}

#[cfg(unix)]
fn sync_parent_directory(path: &Path) -> Result<(), IdentityError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| io_error("synchronize identity directory", path, error))
}

#[cfg(not(unix))]
fn sync_parent_directory(_path: &Path) -> Result<(), IdentityError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("pros-identity-test-{}", Uuid::new_v4()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn identity_path(&self) -> PathBuf {
            self.0.join("node-identity.json")
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn stored_file(identity: &NodeIdentity) -> IdentityFile {
        IdentityFile::from_identity(identity)
    }

    fn write_file(path: &Path, file: &IdentityFile) {
        fs::write(path, serde_json::to_vec_pretty(file).unwrap()).unwrap();
    }

    #[test]
    fn generated_node_ids_are_valid_and_distinct() {
        let first = NodeId::generate();
        let second = NodeId::generate();
        assert_ne!(first, second);
        assert_eq!(NodeId::from_str(first.as_str()).unwrap(), first);
        assert!(NodeId::from_str("node:not-a-uuid").is_err());
    }

    #[test]
    fn generated_keypair_has_matching_public_key() {
        let identity = NodeIdentity::generate();
        let expected = STANDARD_NO_PAD.encode(identity.signing_key.verifying_key().to_bytes());
        assert_eq!(identity.public_identity().public_key, expected);
    }

    #[test]
    fn public_identity_validation_rejects_bad_fingerprint_and_key() {
        let identity = NodeIdentity::generate().public_identity();
        identity.validate().unwrap();

        let mut bad_fingerprint = identity.clone();
        bad_fingerprint.public_key_fingerprint = "sha256:wrong".into();
        assert_eq!(
            bad_fingerprint.validate(),
            Err(PublicIdentityError::FingerprintMismatch)
        );

        let mut bad_key = identity;
        bad_key.public_key = "invalid".into();
        assert_eq!(
            bad_key.validate(),
            Err(PublicIdentityError::InvalidPublicKey)
        );
    }

    #[test]
    fn enrollment_acceptance_signing_is_narrow_and_verifiable() {
        let identity = NodeIdentity::generate();
        let public = identity.public_identity();
        let payload = EnrollmentAcceptancePayload::new(EnrollmentAcceptanceFields {
            enrollment_id: "enrollment:de305d54-75b4-431b-adb2-eb6b9e546014",
            resource_space_id: "space:de305d54-75b4-431b-adb2-eb6b9e546015",
            authority_id: "authority:de305d54-75b4-431b-adb2-eb6b9e546016",
            authority_public_key_fingerprint: "sha256:authority",
            node_id: identity.node_id().as_str(),
            node_public_key_fingerprint: &public.public_key_fingerprint,
            nonce: "nonce:de305d54-75b4-431b-adb2-eb6b9e546017",
            grant_signature: "grant-signature",
        });
        let signature = identity.sign_enrollment_acceptance(&payload);
        verify_enrollment_acceptance_signature(&public, &payload, &signature).unwrap();

        let tampered = EnrollmentAcceptancePayload::new(EnrollmentAcceptanceFields {
            enrollment_id: "enrollment:de305d54-75b4-431b-adb2-eb6b9e546099",
            resource_space_id: "space:de305d54-75b4-431b-adb2-eb6b9e546015",
            authority_id: "authority:de305d54-75b4-431b-adb2-eb6b9e546016",
            authority_public_key_fingerprint: "sha256:authority",
            node_id: identity.node_id().as_str(),
            node_public_key_fingerprint: &public.public_key_fingerprint,
            nonce: "nonce:de305d54-75b4-431b-adb2-eb6b9e546017",
            grant_signature: "grant-signature",
        });
        assert!(verify_enrollment_acceptance_signature(&public, &tampered, &signature).is_err());
    }

    #[test]
    fn pairing_node_proof_is_narrow_and_transcript_bound() {
        let identity = NodeIdentity::generate();
        let public = identity.public_identity();
        let payload = PairingNodeProofPayload::from_transcript_hash([7; 32]);
        let signature = identity.sign_pairing_node_proof(&payload);
        verify_pairing_node_proof_signature(&public, &payload, &signature).unwrap();

        let tampered = PairingNodeProofPayload::from_transcript_hash([8; 32]);
        assert!(verify_pairing_node_proof_signature(&public, &tampered, &signature).is_err());
        assert!(verify_pairing_node_proof_signature(
            &NodeIdentity::generate().public_identity(),
            &payload,
            &signature
        )
        .is_err());
    }

    #[test]
    fn absent_identity_is_created_and_reloaded_without_overwrite() {
        let directory = TestDirectory::new();
        let path = directory.identity_path();
        let store = FileIdentityStore::new(path.clone());
        let first = store.load_or_create().unwrap().public_identity();
        let initial_bytes = fs::read(&path).unwrap();

        let second = store.load_or_create().unwrap().public_identity();
        let fresh_store = FileIdentityStore::new(path.clone());
        let third = fresh_store.load_or_create().unwrap().public_identity();

        assert_eq!(first, second);
        assert_eq!(second, third);
        assert_eq!(fs::read(path).unwrap(), initial_bytes);
    }

    #[test]
    fn malformed_and_truncated_files_fail_without_regeneration() {
        for contents in [b"not-json".as_slice(), br#"{"format_version":1"#] {
            let directory = TestDirectory::new();
            let path = directory.identity_path();
            fs::write(&path, contents).unwrap();
            let before = fs::read(&path).unwrap();

            assert!(matches!(
                FileIdentityStore::new(path.clone()).load_or_create(),
                Err(IdentityError::MalformedFile { .. })
            ));
            assert_eq!(fs::read(path).unwrap(), before);
        }
    }

    #[test]
    fn unsupported_format_version_fails_without_regeneration() {
        let directory = TestDirectory::new();
        let path = directory.identity_path();
        let mut file = stored_file(&NodeIdentity::generate());
        file.format_version = IDENTITY_FORMAT_VERSION + 1;
        write_file(&path, &file);

        assert!(matches!(
            FileIdentityStore::new(path).load_or_create(),
            Err(IdentityError::UnsupportedFormatVersion { .. })
        ));
    }

    #[test]
    fn invalid_node_id_and_key_material_are_rejected() {
        let directory = TestDirectory::new();
        let path = directory.identity_path();
        let mut invalid_id = stored_file(&NodeIdentity::generate());
        invalid_id.node_id = "node:hardware-derived".into();
        write_file(&path, &invalid_id);
        assert!(matches!(
            FileIdentityStore::new(path.clone()).load_or_create(),
            Err(IdentityError::InvalidNodeId { .. })
        ));

        let mut invalid_key = stored_file(&NodeIdentity::generate());
        invalid_key.private_key = "truncated".into();
        write_file(&path, &invalid_key);
        assert!(matches!(
            FileIdentityStore::new(path).load_or_create(),
            Err(IdentityError::InvalidKeyMaterial {
                kind: "private",
                ..
            })
        ));
    }

    #[test]
    fn inconsistent_public_and_private_keys_are_rejected() {
        let directory = TestDirectory::new();
        let path = directory.identity_path();
        let mut file = stored_file(&NodeIdentity::generate());
        file.public_key = NodeIdentity::generate().public_identity().public_key;
        write_file(&path, &file);

        assert!(matches!(
            FileIdentityStore::new(path).load_or_create(),
            Err(IdentityError::InconsistentKeyMaterial { .. })
        ));
    }

    #[test]
    fn corruption_never_silently_regenerates_identity() {
        let directory = TestDirectory::new();
        let path = directory.identity_path();
        fs::write(&path, b"corrupt identity").unwrap();
        let before = fs::read(&path).unwrap();
        let store = FileIdentityStore::new(path.clone());

        assert!(store.load_or_create().is_err());
        assert!(store.load_or_create().is_err());
        assert_eq!(fs::read(path).unwrap(), before);
    }

    #[test]
    fn public_serialization_and_debug_never_expose_private_key() {
        let identity = NodeIdentity::generate();
        let private_key = STANDARD_NO_PAD.encode(identity.signing_key.to_bytes());
        let public_json = serde_json::to_string(&identity.public_identity()).unwrap();
        let debug = format!("{identity:?}");

        assert!(!public_json.contains("private"));
        assert!(!public_json.contains(&private_key));
        assert!(!debug.contains("private"));
        assert!(!debug.contains(&private_key));
    }

    #[test]
    fn concurrent_creation_returns_one_identity() {
        let directory = TestDirectory::new();
        let path = directory.identity_path();
        let barrier = Arc::new(Barrier::new(8));
        let handles = (0..8)
            .map(|_| {
                let path = path.clone();
                let barrier = barrier.clone();
                thread::spawn(move || {
                    barrier.wait();
                    FileIdentityStore::new(path)
                        .load_or_create()
                        .unwrap()
                        .public_identity()
                })
            })
            .collect::<Vec<_>>();
        let identities = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>();

        assert!(identities.iter().all(|identity| identity == &identities[0]));
        assert!(!path.with_file_name(".node-identity.json.creating").exists());
    }

    #[cfg(unix)]
    #[test]
    fn created_identity_is_private_to_current_user() {
        use std::os::unix::fs::PermissionsExt;
        let directory = TestDirectory::new();
        let path = directory.identity_path();
        FileIdentityStore::new(path.clone())
            .load_or_create()
            .unwrap();
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
