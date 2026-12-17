//! The wire format between an OPRF node and a remote authenticator.
//!
//! A remote authenticator is an HTTP service that authenticates OPRF requests for a node. For
//! every request, the node sends `POST {url}` with `Content-Type: application/json`, where `url`
//! is the module's configured endpoint. The body is the JSON of the client's
//! [`OprfRequest`](super::OprfRequest), with the client's auth as sent:
//!
//! ```json
//! { "request_id": "<uuid>", "blinded_query": <point>, "auth": <client auth> }
//! ```
//!
//! A remote authenticator must bind its check to `blinded_query`, or an authorization can be
//! replayed with another query. It answers:
//!
//! | Status | Body | The node closes the client's websocket with |
//! |---|---|---|
//! | 200 | [`RemoteAuthAccepted`] | nothing: it continues with that key |
//! | 4xx | [`RemoteAuthRejected`] with a code in 4500–4999 | `code` and `reason`, truncated to 123 bytes |
//! | 4xx | anything else | [`AUTH_FAILED`](super::oprf_error_codes::AUTH_FAILED), `authenticator returned an error` |
//! | 503 | ignored | 1013 (try again later) |
//! | anything else | ignored | 1011 (authenticator unavailable) |
//!
//! Any 4xx status rejects the request, so a web framework that answers a request it cannot parse
//! on its own, such as axum with 422, rejects it too.
//!
//! The `reason` reaches the client verbatim and must not contain sensitive data.

use serde::{Deserialize, Serialize};

use crate::OprfKeyId;

/// The body of a remote authenticator's answer that accepts a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthAccepted {
    /// The OPRF key the node uses for the request.
    pub oprf_key_id: OprfKeyId,
}

/// The body of a remote authenticator's answer that rejects a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthRejected {
    /// The websocket close code, in 4500–4999.
    pub code: u16,
    /// Why the request was rejected, sent to the client verbatim.
    pub reason: String,
}
