//! Bounded HTTP client for the opaque-envelope relay.
//!
//! The relay transports bytes only. MLS authentication and encryption remain
//! the responsibility of the calling client.

use std::fmt;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::Value;
use ureq::{http::Response, Agent, Body};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::MAX_MLS_MESSAGE_BYTES;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_POLL_LIMIT: u32 = 16;
const TOKEN_BYTES: usize = 43;
const IDENTIFIER_HEX_BYTES: usize = 32;

/// Error returned by the relay HTTP boundary.
#[derive(Debug)]
pub struct RelayClientError {
    message: String,
    status: Option<u16>,
}

impl RelayClientError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status: None,
        }
    }

    fn http_status(operation: &str, status: u16) -> Self {
        Self {
            message: format!("relay {operation} returned HTTP {status}"),
            status: Some(status),
        }
    }

    fn transport(operation: &str, error: ureq::Error) -> Self {
        Self::new(format!("relay {operation} request failed: {error}"))
    }

    /// HTTP status from the relay, when the failure was an HTTP response.
    pub fn status(&self) -> Option<u16> {
        self.status
    }
}

impl fmt::Display for RelayClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for RelayClientError {}

/// Result type for relay-client operations.
pub type RelayResult<T> = std::result::Result<T, RelayClientError>;

/// Provisioned mailbox credentials. Split these before passing capabilities
/// to different client roles; writer and reader capabilities are distinct.
pub struct MailboxCredentials {
    mailbox_id: String,
    writer_token: Zeroizing<String>,
    reader_token: Zeroizing<String>,
}

impl MailboxCredentials {
    /// Construct credentials received through an independently trusted setup.
    pub fn from_parts(
        mailbox_id: impl Into<String>,
        writer_token: impl Into<String>,
        reader_token: impl Into<String>,
    ) -> RelayResult<Self> {
        let mailbox_id = mailbox_id.into();
        let writer_token = Zeroizing::new(writer_token.into());
        let reader_token = Zeroizing::new(reader_token.into());

        validate_hex_identifier(&mailbox_id, "mailbox ID")?;
        validate_token(writer_token.as_str(), "writer token")?;
        validate_token(reader_token.as_str(), "reader token")?;
        if writer_token.as_str() == reader_token.as_str() {
            return Err(RelayClientError::new(
                "writer and reader capabilities must use distinct tokens",
            ));
        }

        Ok(Self {
            mailbox_id,
            writer_token,
            reader_token,
        })
    }

    /// Separate the mailbox's writer and reader bearer capabilities.
    ///
    /// The returned values are non-Clone and redact their tokens from Debug.
    /// Provisioning code should transfer each capability only to its intended
    /// device through an authenticated channel.
    pub fn into_capabilities(self) -> (MailboxWriter, MailboxReader) {
        let writer = MailboxWriter {
            mailbox_id: self.mailbox_id.clone(),
            token: self.writer_token,
        };
        let reader = MailboxReader {
            mailbox_id: self.mailbox_id,
            token: self.reader_token,
        };
        (writer, reader)
    }
}

impl fmt::Debug for MailboxCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MailboxCredentials")
            .field("mailbox_id", &self.mailbox_id)
            .field("writer_token", &"[REDACTED]")
            .field("reader_token", &"[REDACTED]")
            .finish()
    }
}

/// Capability that permits submitting envelopes to one mailbox.
pub struct MailboxWriter {
    mailbox_id: String,
    token: Zeroizing<String>,
}

impl MailboxWriter {
    /// Public mailbox identifier. It is not an authentication credential.
    pub fn mailbox_id(&self) -> &str {
        &self.mailbox_id
    }
}

impl fmt::Debug for MailboxWriter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MailboxWriter")
            .field("mailbox_id", &self.mailbox_id)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// Capability that permits polling and acknowledging one mailbox.
pub struct MailboxReader {
    mailbox_id: String,
    token: Zeroizing<String>,
}

impl MailboxReader {
    /// Public mailbox identifier. It is not an authentication credential.
    pub fn mailbox_id(&self) -> &str {
        &self.mailbox_id
    }
}

impl fmt::Debug for MailboxReader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MailboxReader")
            .field("mailbox_id", &self.mailbox_id)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// Acknowledgement returned after the relay accepts an envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryReceipt {
    pub sequence: u64,
    pub duplicate: bool,
    pub expires_at: u64,
}

/// An opaque envelope retrieved from a mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedEnvelope {
    pub sequence: u64,
    pub envelope: Vec<u8>,
    pub created_at: u64,
    pub expires_at: u64,
}

/// HTTPS-capable client for the repository's bounded opaque-envelope API.
///
/// Plain HTTP is accepted only for loopback development endpoints. Redirects
/// are disabled so capability-bearing requests cannot be forwarded elsewhere.
pub struct RelayClient {
    base_url: String,
    agent: Agent,
}

impl RelayClient {
    /// Create a client with a 15-second global request timeout.
    pub fn new(base_url: &str) -> RelayResult<Self> {
        Self::with_timeout(base_url, DEFAULT_TIMEOUT)
    }

    /// Create a client with an explicit, non-zero global request timeout.
    pub fn with_timeout(base_url: &str, timeout: Duration) -> RelayResult<Self> {
        if timeout.is_zero() {
            return Err(RelayClientError::new(
                "relay request timeout must be greater than zero",
            ));
        }

        let parsed =
            Url::parse(base_url).map_err(|_| RelayClientError::new("relay URL is invalid"))?;
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.as_str().contains('@')
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || parsed.path() != "/"
        {
            return Err(RelayClientError::new(
                "relay URL must not contain credentials, a path, query, or fragment",
            ));
        }

        let loopback = match parsed.host() {
            Some(Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
            Some(Host::Ipv4(address)) => address.is_loopback(),
            Some(Host::Ipv6(address)) => address.is_loopback(),
            None => false,
        };
        let secure = parsed.scheme() == "https";
        if !(secure || (parsed.scheme() == "http" && loopback)) {
            return Err(RelayClientError::new(
                "relay URL must use HTTPS; HTTP is allowed only for loopback",
            ));
        }

        let base_url = parsed.as_str().trim_end_matches('/').to_owned();
        let agent: Agent = Agent::config_builder()
            .timeout_global(Some(timeout))
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .into();

        Ok(Self { base_url, agent })
    }

    /// Provision a mailbox through the relay administrator capability.
    ///
    /// This operation belongs to the trusted provisioning service, not an
    /// ordinary end-user device. The relay does not authenticate identities.
    pub fn create_mailbox(&self, admin_token: &str) -> RelayResult<MailboxCredentials> {
        validate_token(admin_token, "administrator token")?;
        let authorization = Zeroizing::new(format!("Bearer {admin_token}"));
        let response = self
            .agent
            .post(self.endpoint("/v1/mailboxes"))
            .header("Authorization", authorization.as_str())
            .header("Content-Type", "application/json")
            .send("{}")
            .map_err(|error| RelayClientError::transport("mailbox creation", error))?;

        let mut value = self.read_json(response, "mailbox creation", &[201])?;
        let mailbox_id = take_string(&mut value, "mailbox_id")?;
        let writer_token = take_string(&mut value, "writer_token")?;
        let reader_token = take_string(&mut value, "reader_token")?;

        MailboxCredentials::from_parts(mailbox_id, writer_token, reader_token)
    }

    /// Revoke a mailbox and both bearer capabilities using the admin secret.
    pub fn revoke_mailbox(&self, admin_token: &str, mailbox_id: &str) -> RelayResult<()> {
        validate_token(admin_token, "administrator token")?;
        validate_hex_identifier(mailbox_id, "mailbox ID")?;
        let authorization = Zeroizing::new(format!("Bearer {admin_token}"));
        let response = self
            .agent
            .delete(self.endpoint(&format!("/v1/mailboxes/{mailbox_id}")))
            .header("Authorization", authorization.as_str())
            .call()
            .map_err(|error| RelayClientError::transport("mailbox revocation", error))?;

        let status = response.status().as_u16();
        if status != 204 {
            return Err(RelayClientError::http_status("mailbox revocation", status));
        }
        Ok(())
    }

    /// Submit an opaque envelope using a caller-supplied 128-bit idempotency key.
    ///
    /// A retry must reuse both the same idempotency key and the exact envelope
    /// bytes. The key must be generated by the caller from a cryptographic RNG.
    pub fn send_envelope(
        &self,
        mailbox: &MailboxWriter,
        envelope: &[u8],
        idempotency_key: &str,
    ) -> RelayResult<DeliveryReceipt> {
        validate_hex_identifier(idempotency_key, "idempotency key")?;
        validate_envelope(envelope)?;

        let authorization = Zeroizing::new(format!("Bearer {}", mailbox.token.as_str()));
        let response = self
            .agent
            .post(self.endpoint(&format!("/v1/mailboxes/{}/messages", mailbox.mailbox_id)))
            .header("Authorization", authorization.as_str())
            .header("Content-Type", "application/octet-stream")
            .header("Idempotency-Key", idempotency_key)
            .send(envelope)
            .map_err(|error| RelayClientError::transport("envelope submission", error))?;

        let status = response.status().as_u16();
        let mut value = self.read_json(response, "envelope submission", &[200, 202])?;
        let sequence = take_u64(&mut value, "sequence")?;
        let duplicate = take_bool(&mut value, "duplicate")?;
        let expires_at = take_u64(&mut value, "expires_at")?;

        if sequence == 0 || (status == 200) != duplicate {
            return Err(RelayClientError::new(
                "relay returned an inconsistent delivery receipt",
            ));
        }

        Ok(DeliveryReceipt {
            sequence,
            duplicate,
            expires_at,
        })
    }

    /// Poll a bounded page of opaque envelopes after a relay sequence number.
    ///
    /// The client caps one page at 16 envelopes to bound decoded response
    /// memory. Use the last returned sequence as the cursor for later pages.
    pub fn poll(
        &self,
        mailbox: &MailboxReader,
        after: u64,
        limit: u32,
    ) -> RelayResult<Vec<ReceivedEnvelope>> {
        if limit == 0 || limit > MAX_POLL_LIMIT {
            return Err(RelayClientError::new(format!(
                "poll limit must be in 1..={MAX_POLL_LIMIT}"
            )));
        }

        let authorization = Zeroizing::new(format!("Bearer {}", mailbox.token.as_str()));
        let response = self
            .agent
            .get(self.endpoint(&format!(
                "/v1/mailboxes/{}/messages?after={after}&limit={limit}",
                mailbox.mailbox_id
            )))
            .header("Authorization", authorization.as_str())
            .call()
            .map_err(|error| RelayClientError::transport("mailbox polling", error))?;

        let mut value = self.read_json(response, "mailbox polling", &[200])?;
        let messages = value
            .as_object_mut()
            .and_then(|object| object.remove("messages"))
            .and_then(|messages| messages.as_array().cloned())
            .ok_or_else(|| RelayClientError::new("relay response has no messages array"))?;

        if messages.len() > limit as usize {
            return Err(RelayClientError::new(
                "relay returned more messages than the requested page size",
            ));
        }

        let mut previous_sequence = after;
        let mut received = Vec::with_capacity(messages.len());
        for mut message in messages {
            let sequence = take_u64(&mut message, "sequence")?;
            let encoded = take_string(&mut message, "envelope_b64")?;
            let created_at = take_u64(&mut message, "created_at")?;
            let expires_at = take_u64(&mut message, "expires_at")?;

            if sequence <= previous_sequence || expires_at < created_at {
                return Err(RelayClientError::new(
                    "relay returned invalid message ordering or timestamps",
                ));
            }
            previous_sequence = sequence;

            let envelope = STANDARD.decode(encoded.as_bytes()).map_err(|_| {
                RelayClientError::new("relay returned invalid Base64 envelope data")
            })?;
            validate_envelope(&envelope)?;

            received.push(ReceivedEnvelope {
                sequence,
                envelope,
                created_at,
                expires_at,
            });
        }

        Ok(received)
    }

    /// Acknowledge and remove one successfully processed envelope.
    pub fn acknowledge(&self, mailbox: &MailboxReader, sequence: u64) -> RelayResult<()> {
        if sequence == 0 {
            return Err(RelayClientError::new(
                "relay sequence must be a positive integer",
            ));
        }

        let authorization = Zeroizing::new(format!("Bearer {}", mailbox.token.as_str()));
        let response = self
            .agent
            .delete(self.endpoint(&format!(
                "/v1/mailboxes/{}/messages/{sequence}",
                mailbox.mailbox_id
            )))
            .header("Authorization", authorization.as_str())
            .call()
            .map_err(|error| RelayClientError::transport("message acknowledgement", error))?;

        let status = response.status().as_u16();
        if status != 204 {
            return Err(RelayClientError::http_status(
                "message acknowledgement",
                status,
            ));
        }
        Ok(())
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    fn read_json(
        &self,
        mut response: Response<Body>,
        operation: &str,
        allowed_statuses: &[u16],
    ) -> RelayResult<Value> {
        let status = response.status().as_u16();
        if !allowed_statuses.contains(&status) {
            return Err(RelayClientError::http_status(operation, status));
        }

        let bytes = response
            .body_mut()
            .with_config()
            .limit((MAX_RESPONSE_BYTES + 1) as u64)
            .read_to_vec()
            .map_err(|error| {
                RelayClientError::new(format!("relay {operation} response read failed: {error}"))
            })?;
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err(RelayClientError::new(format!(
                "relay {operation} response exceeds the client size limit"
            )));
        }

        serde_json::from_slice(&bytes)
            .map_err(|_| RelayClientError::new(format!("relay {operation} returned invalid JSON")))
    }
}

fn validate_token(token: &str, field: &str) -> RelayResult<()> {
    if token.len() != TOKEN_BYTES
        || !token.is_ascii()
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(RelayClientError::new(format!(
            "{field} must be a 43-character URL-safe token"
        )));
    }
    Ok(())
}

fn validate_hex_identifier(value: &str, field: &str) -> RelayResult<()> {
    if value.len() != IDENTIFIER_HEX_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(RelayClientError::new(format!(
            "{field} must be 32 lowercase hexadecimal characters"
        )));
    }
    Ok(())
}

fn validate_envelope(envelope: &[u8]) -> RelayResult<()> {
    if envelope.is_empty() || envelope.len() > MAX_MLS_MESSAGE_BYTES {
        return Err(RelayClientError::new(format!(
            "envelope size must be in 1..={MAX_MLS_MESSAGE_BYTES} bytes"
        )));
    }
    Ok(())
}

fn take_string(value: &mut Value, key: &str) -> RelayResult<String> {
    let field = value
        .as_object_mut()
        .and_then(|object| object.remove(key))
        .ok_or_else(|| RelayClientError::new(format!("relay response is missing {key}")))?;
    match field {
        Value::String(value) => Ok(value),
        _ => Err(RelayClientError::new(format!(
            "relay response field {key} has the wrong type"
        ))),
    }
}

fn take_u64(value: &mut Value, key: &str) -> RelayResult<u64> {
    value
        .as_object_mut()
        .and_then(|object| object.remove(key))
        .and_then(|field| field.as_u64())
        .ok_or_else(|| {
            RelayClientError::new(format!(
                "relay response field {key} is not a non-negative integer"
            ))
        })
}

fn take_bool(value: &mut Value, key: &str) -> RelayResult<bool> {
    value
        .as_object_mut()
        .and_then(|object| object.remove(key))
        .and_then(|field| field.as_bool())
        .ok_or_else(|| {
            RelayClientError::new(format!("relay response field {key} is not a boolean"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_http_is_allowed_but_remote_http_is_rejected() {
        assert!(RelayClient::new("http://127.0.0.1:8780").is_ok());
        assert!(RelayClient::new("http://localhost:8780").is_ok());
        assert!(RelayClient::new("http://[::1]:8780").is_ok());
        assert!(RelayClient::new("http://relay.example.test").is_err());
        assert!(RelayClient::new("https://relay.example.test").is_ok());
    }

    #[test]
    fn relay_url_rejects_embedded_secrets_and_non_root_paths() {
        assert!(RelayClient::new("https://user:pass@relay.example.test").is_err());
        assert!(RelayClient::new("https://user@relay.example.test").is_err());
        assert!(RelayClient::new("https://relay.example.test/api").is_err());
        assert!(RelayClient::new("https://relay.example.test/?token=secret").is_err());
        assert!(RelayClient::new("https://relay.example.test/#fragment").is_err());
        assert!(RelayClient::with_timeout("https://relay.example.test", Duration::ZERO).is_err());
    }

    #[test]
    fn mailbox_capabilities_are_separated_and_redacted() {
        let writer_token = "W".repeat(TOKEN_BYTES);
        let reader_token = "R".repeat(TOKEN_BYTES);
        let credentials = MailboxCredentials::from_parts(
            "0123456789abcdef0123456789abcdef",
            writer_token.clone(),
            reader_token.clone(),
        )
        .expect("valid mailbox credentials");

        let debug = format!("{credentials:?}");
        assert!(!debug.contains(&writer_token));
        assert!(!debug.contains(&reader_token));

        let (writer, reader) = credentials.into_capabilities();
        assert_eq!(writer.mailbox_id(), reader.mailbox_id());
        assert!(!format!("{writer:?}").contains(&writer_token));
        assert!(!format!("{reader:?}").contains(&reader_token));

        assert!(MailboxCredentials::from_parts(
            "not-a-mailbox",
            writer_token.clone(),
            reader_token.clone()
        )
        .is_err());
        assert!(MailboxCredentials::from_parts(
            "0123456789abcdef0123456789abcdef",
            "short",
            reader_token.clone()
        )
        .is_err());
        assert!(MailboxCredentials::from_parts(
            "0123456789abcdef0123456789abcdef",
            writer_token.clone(),
            writer_token
        )
        .is_err());
    }

    #[test]
    fn invalid_envelopes_keys_and_poll_bounds_fail_before_network_io() {
        let client = RelayClient::new("http://127.0.0.1:8780").expect("client");
        let credentials = MailboxCredentials::from_parts(
            "0123456789abcdef0123456789abcdef",
            "W".repeat(TOKEN_BYTES),
            "R".repeat(TOKEN_BYTES),
        )
        .expect("mailbox");
        let (writer, reader) = credentials.into_capabilities();

        assert!(client
            .send_envelope(&writer, b"", "0123456789abcdef0123456789abcdef")
            .is_err());
        assert!(client
            .send_envelope(&writer, b"ciphertext", "invalid")
            .is_err());
        assert!(client.poll(&reader, 0, 0).is_err());
        assert!(client.poll(&reader, 0, MAX_POLL_LIMIT + 1).is_err());
        assert!(client.acknowledge(&reader, 0).is_err());
        assert!(client
            .revoke_mailbox("A".repeat(TOKEN_BYTES).as_str(), "invalid")
            .is_err());
    }
}
