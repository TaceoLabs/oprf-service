use std::num::NonZeroU16;
use std::time::{Duration, Instant};

use axum::{
    Router,
    extract::{
        Query, State, WebSocketUpgrade,
        ws::{self, CloseFrame, WebSocket, close_code},
    },
    response::IntoResponse,
    routing::any,
};
use axum_extra::TypedHeader;
use http::StatusCode;
use oprf_core::{
    ciphersuite::Ciphersuite as _,
    ddlog_equality::shamir::{DLogCommitmentsShamir, DLogProofShareShamir},
};
use oprf_types::{
    Curve,
    api::{OprfRequest, OprfRequestAuthService, OprfResponse, oprf_error_codes},
    crypto::PartyId,
};
use semver::VersionReq;
use serde::{Deserialize, Serialize};
use tracing::{Instrument, instrument};
use uuid::Uuid;

use crate::{
    api::{errors::Error, version_header::ProtocolVersion},
    metrics,
    services::{
        open_sessions::OpenSessions,
        oprf_key_material_store::{OprfKeyMaterialStore, OprfSession},
    },
};

/// Optional `request_id` query parameter, sent by clients >= `taceo-oprf-client` v0.10.0.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct RequestIdQuery {
    pub(crate) request_id: Option<Uuid>,
}

#[derive(Debug, Clone, Deserialize)]
struct OprfQuery {
    version: Option<ProtocolVersion>,
    request_id: Option<Uuid>,
}

pub(crate) struct OprfModuleState<ReqAuth> {
    pub(crate) party_id: PartyId,
    pub(crate) threshold: NonZeroU16,
    pub(crate) oprf_material_store: OprfKeyMaterialStore,
    pub(crate) open_sessions: OpenSessions,
    pub(crate) req_auth_service: OprfRequestAuthService<ReqAuth>,
    pub(crate) version_req: VersionReq,
    pub(crate) max_message_size: usize,
    pub(crate) max_connection_lifetime: Duration,
    pub(crate) websocket_shutdown_timeout: Duration,
}

impl<ReqAuth> Clone for OprfModuleState<ReqAuth> {
    fn clone(&self) -> Self {
        Self {
            party_id: self.party_id,
            threshold: self.threshold,
            oprf_material_store: self.oprf_material_store.clone(),
            open_sessions: self.open_sessions.clone(),
            req_auth_service: self.req_auth_service.clone(),
            version_req: self.version_req.clone(),
            max_message_size: self.max_message_size,
            max_connection_lifetime: self.max_connection_lifetime,
            websocket_shutdown_timeout: self.websocket_shutdown_timeout,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HumanReadable {
    Yes,
    No,
}

/// # Web-socket Handler
///
/// Handles the creation and lifecycle of a web-socket session for OPRF requests.
///
/// ## Max Message Size
///
/// Sets the `max_message_size` for the web-socket to the provided value. Implementations are encouraged to use a very conservative value here. We only expect exactly two kinds of messages, and those are very small (depending on your authentication request), therefore we can reject larger requests efficiently.
///
/// ## Session Locking
///
/// The created web-socket connection holds all the information bound to the session. At the very start of the session, it tries to lock the requested session-id with the [`OpenSessions`] service, as no two sessions with the same id must be handled at the same time.
///
/// ## Client Protocol Version Requirement
///
/// Clients are required to announce the protocol version they implement using [Semantic Versioning (semver)].
///
/// The version must be provided either:
/// - via the custom HTTP header [`oprf_types::api::OPRF_PROTOCOL_VERSION_HEADER`], or
/// - as a query parameter of the request URL.
///
/// If both mechanisms are present and valid, the HTTP header takes precedence over the query parameter. If either of the versions is corrupted, it will reject the request.
///
/// Connections that do not provide a valid protocol version are rejected before the web-socket session is established.
///
/// ## Randomness & Session Data
///
/// The generated randomness (which is not allowed to be used twice and shall not leak) only lives in the created task and is consumed when the session finishes (also releasing the session-id lock).
///
/// ## Connection Lifetime
///
/// Every web-socket only lives for `max_connection_lifetime`. As soon as the upgrade finishes, the timer starts. If a session takes longer than this defined amount, the server will send a `Close` frame and deconstructs the session (also deleting all cryptographic material bound to the session).
///
/// ## Error Handling
///
/// Adds a `failed_upgrade` handler that logs the error.
///
/// ## Session Flow
///
/// See [`partial_oprf`] for the flow of the web-socket connection. If the session finishes successfully, encounters an error, the user closes the connection, or we run into a timeout, the implementation will try to initiate a graceful shutdown of the web-socket connection (closing handshake). We do this on a best-effort basis but are very restrictive on what we expect. We close any session that sends invalid requests/authentication. If sending the `Close` frame fails, we simply ignore the error and destruct everything associated with the session.
async fn oprf_ws_handler<ReqAuth: for<'de> Deserialize<'de> + Send + 'static>(
    State(state): State<OprfModuleState<ReqAuth>>,
    websocket_upgrade: WebSocketUpgrade,
    header_version: Option<TypedHeader<ProtocolVersion>>,
    Query(OprfQuery {
        version: query_version,
        request_id: query_request_id,
    }): Query<OprfQuery>,
) -> axum::response::Response {
    let Some(client_version) = parse_client_header(header_version, query_version) else {
        tracing::warn!(user_error = true, "missing client version");
        return (StatusCode::BAD_REQUEST, "missing client version").into_response();
    };
    let parent_span = tracing::Span::current();
    parent_span.record("client_version", client_version.to_string());
    if state.version_req.matches(&client_version) {
        websocket_upgrade
            .max_message_size(state.max_message_size)
            .on_failed_upgrade(|err| {
                tracing::warn!(user_error=true, %err, "could not establish websocket connection");
            })
            .on_upgrade(move |ws| {
                async move { partial_oprf(ws, state, query_request_id).await }
                    .instrument(parent_span)
            })
    } else {
        let msg = format!(
            "invalid version, expected: {} got: {client_version}",
            state.version_req
        );
        tracing::warn!(user_error = true, "{msg}");
        metrics::request::inc_client_version_mismatch();
        (StatusCode::BAD_REQUEST, msg).into_response()
    }
}

async fn partial_oprf<ReqAuth: for<'de> Deserialize<'de> + Send + 'static>(
    mut socket: WebSocket,
    state: OprfModuleState<ReqAuth>,
    query_request_id: Option<Uuid>,
) {
    let close_frame = match tokio::time::timeout(
        state.max_connection_lifetime,
        partial_oprf_inner::<ReqAuth>(
            &mut socket,
            query_request_id,
            state.party_id,
            state.threshold,
            state.open_sessions,
            state.oprf_material_store,
            state.req_auth_service,
        ),
    )
    .await
    {
        Ok(Ok(session_id)) => {
            tracing::trace!("successfully created nullifier for {session_id}");
            metrics::request::inc_success();
            Some(CloseFrame {
                code: close_code::NORMAL,
                reason: "success".into(),
            })
        }
        Ok(Err(err)) => err.into_close_frame(),
        Err(_) => {
            tracing::trace!("session ran into timeout");
            metrics::request::inc_client_timeout();
            Some(CloseFrame {
                code: oprf_error_codes::TIMEOUT,
                reason: "timeout".into(),
            })
        }
    };

    if tokio::time::timeout(
        state.websocket_shutdown_timeout,
        teardown_websocket(socket, close_frame),
    )
    .await
    .is_err()
    {
        tracing::trace!("timeout during web-socket teardown");
    }
}

#[instrument(level = "info", skip_all)]
async fn teardown_websocket(mut ws: WebSocket, close_frame: Option<CloseFrame>) {
    tracing::trace!("initiating teardown websocket");

    if let Some(close_frame) = close_frame {
        tracing::trace!("sending close frame: {close_frame:?}");
        if let Err(err) = ws.send(ws::Message::Close(Some(close_frame))).await {
            tracing::trace!(?err, "received error during sending close frame");
            return;
        }
    }

    while let Some(msg) = ws.recv().await {
        match msg {
            Ok(ws::Message::Close(close)) => {
                tracing::trace!("client send close frame: {close:?}");
            }
            Ok(message) => {
                tracing::debug!("unexpected frame by client during teardown drain: {message:?}");
            }
            Err(_) => {
                tracing::trace!("client went away - web-socket connection closed");
                return;
            }
        }
    }

    tracing::trace!("successfully tore down web-socket connection");
}

/// The whole life-cycle of a single user session.
///
/// 1) Read the [`OprfRequest`] of the user. Accepts `Text` and `Binary` frames and deserializes the request with `json` or `cbor` respectively.
/// 2) Verifies the implementation dependent authentication part with the provided [`OprfRequestAuthService`].
/// 3) Computes the nodes partial contribution for the session. The created randomness does not leave the task.
/// 4) Sends the commitment back to the user (using same serialization as the user).
/// 5) Read the [`DLogCommitmentsShamir`] of the user. Accepts `Text` and `Binary` frames and deserializes the request with `json` or `cbor` respectively.
/// 6) Finalizes the proof share for the session and sends it back to the user (same serialization as the initial request of the user).
///
/// Clients may and will close the connection at any point because they only need `threshold` amount of sessions, therefore it is very much expected that sane clients send a `Close` frame at any point (or simply drop the connection). This method handles this gracefully at any point.
#[instrument(
    level = "info",
    skip_all,
    name = "partial_oprf",
    fields(request_id = tracing::field::Empty, oprf_key_id = tracing::field::Empty)
)]
async fn partial_oprf_inner<ReqAuth: for<'de> Deserialize<'de> + Send + 'static>(
    socket: &mut WebSocket,
    query_request_id: Option<Uuid>,
    party_id: PartyId,
    threshold: NonZeroU16,
    open_sessions: OpenSessions,
    oprf_material_store: OprfKeyMaterialStore,
    req_auth_service: OprfRequestAuthService<ReqAuth>,
) -> Result<Uuid, Error> {
    metrics::request::inc_oprf_request();
    tracing::trace!("new oprf session - reading request...");
    let (init_request, human_readable) = read_request::<OprfRequest<ReqAuth>>(socket).await?;

    // Some setup before we start processing - setup span and reserve the session ID
    let request_id = init_request.request_id;
    if query_request_id.is_some_and(|query_request_id| query_request_id != request_id) {
        return Err(Error::RequestIdMismatch);
    }
    tracing::trace!("starting with request id: {request_id}");
    let oprf_span = tracing::Span::current();
    oprf_span.record("request_id", request_id.to_string());

    // this session guard need to live throughout the whole run. Do not touch except you really know what you are doing (you really don't want to move this, this must be at the very top of the method).
    let _session_guard = open_sessions.insert_new_session(request_id)?;

    let (session, response) = init_session(
        init_request,
        party_id,
        &req_auth_service,
        &oprf_material_store,
    )
    .await?;
    // record the key-id for the span
    oprf_span.record("oprf_key_id", session.key_id().to_string());

    write_response(response, human_readable, socket).await?;

    let (challenge_request, still_human_readable) =
        read_request::<DLogCommitmentsShamir<Curve>>(socket).await?;
    if still_human_readable != human_readable {
        tracing::trace!("user switched encoding between round 1 and round 2. Will reject");
        return Err(Error::UnexpectedMessage);
    }

    let proof_share =
        challenge(challenge_request, request_id, party_id, threshold, session).await?;

    tracing::trace!("sending challenge response to client...");
    write_response(proof_share, human_readable, socket).await?;
    Ok(request_id)
}

#[instrument(level = "info", skip_all)]
async fn init_session<ReqAuth: for<'de> Deserialize<'de> + Send + 'static>(
    init_request: OprfRequest<ReqAuth>,
    party_id: PartyId,
    req_auth_service: &OprfRequestAuthService<ReqAuth>,
    oprf_material_store: &OprfKeyMaterialStore,
) -> Result<(OprfSession, OprfResponse), Error> {
    let start_part_one = Instant::now();
    tracing::trace!("checking that blinded query is not zero...");
    // check that blinded query (B) is not the identity element
    if init_request.blinded_query == Curve::identity() {
        return Err(Error::BlindedQueryIsIdentity);
    }

    tracing::trace!("verifying request with auth service...");
    let start_verify = Instant::now();
    let oprf_key_id = req_auth_service.authenticate(&init_request).await?;
    metrics::request::record_verify_duration(start_verify.elapsed());

    tracing::trace!("initiating session with key id {oprf_key_id:?}...");
    let (session, commitments) = oprf_material_store
        .partial_commit(init_request.blinded_query, oprf_key_id)
        .await?;

    let response = OprfResponse {
        commitments,
        party_id,
        oprf_pub_key_with_epoch: session.public_key_with_epoch(),
    };
    metrics::request::record_part1_duration(start_part_one.elapsed());
    Ok((session, response))
}

#[instrument(level = "info", skip_all)]
async fn challenge(
    challenge: DLogCommitmentsShamir<Curve>,
    request_id: Uuid,
    party_id: PartyId,
    threshold: NonZeroU16,
    session: OprfSession,
) -> Result<DLogProofShareShamir<Curve>, Error> {
    let start_part_two = Instant::now();
    let coeffs = challenge.get_contributing_parties();
    let num_coeffs = coeffs.len();
    if num_coeffs != usize::from(threshold.get()) {
        return Err(Error::ThresholdContributingPartiesMissmatch {
            threshold: threshold.get(),
            num_coeffs,
        });
    }
    let my_coeff = party_id.evaluation_point();
    if !coeffs.contains(&my_coeff) {
        return Err(Error::MissingMyCoefficient);
    }
    let mut unique_coeffs = coeffs.to_vec();
    if !unique_coeffs.is_sorted() {
        return Err(Error::ContributionsNotSorted);
    }
    unique_coeffs.dedup();
    if unique_coeffs.len() != num_coeffs {
        return Err(Error::DuplicateCoefficients);
    }

    tracing::trace!("finalizing session...");
    let proof_share = OprfKeyMaterialStore::challenge(request_id, party_id, session, challenge);
    metrics::request::record_part2_duration(start_part_two.elapsed());
    Ok(proof_share)
}

/// Attempts to read a `Msg` from the web-socket. Accepts `Text` and `Binary` frames and tries to deserialize the message with either `json` or `cbor`.
///
/// # Errors
/// Returns the corresponding error if either the peer closes the connection (gracefully with a `Close` frame or not) or if the `Msg` cannot be serialized with the corresponding format.
#[instrument(level = "info", skip_all)]
async fn read_request<Msg: for<'de> Deserialize<'de>>(
    socket: &mut WebSocket,
) -> Result<(Msg, HumanReadable), Error> {
    tracing::trace!("read request..");
    let res = match socket.recv().await.ok_or(Error::ConnectionClosed)?? {
        ws::Message::Text(json) => (
            serde_json::from_slice::<Msg>(json.as_bytes())?,
            HumanReadable::Yes,
        ),
        ws::Message::Binary(cbor) => (ciborium::from_reader(cbor.as_ref())?, HumanReadable::No),
        ws::Message::Close(_) => return Err(Error::ConnectionClosed),
        _ => return Err(Error::UnexpectedMessage),
    };
    Ok(res)
}

/// Attempts to write a `Msg` to the web-socket. Depending on `human_readable` either sends a `Text` (`json`) frame or `Binary` (`cbor`) frame.
#[instrument(level = "info", skip_all)]
async fn write_response<Msg: Serialize>(
    response: Msg,
    human_readable: HumanReadable,
    socket: &mut WebSocket,
) -> Result<(), Error> {
    tracing::trace!("write response..");
    let msg = match human_readable {
        HumanReadable::Yes => {
            let msg = serde_json::to_string(&response).expect("Can serialize response");
            ws::Message::text(msg)
        }
        HumanReadable::No => {
            let mut buf = Vec::new();
            ciborium::into_writer(&response, &mut buf).expect("Can serialize response");
            ws::Message::binary(buf)
        }
    };
    socket.send(msg).await?;
    Ok(())
}

/// Tries to determine the client version of the request by checking the http header and query parameters. At least one of those must be present. The query takes precedence.
///
/// Returns `None` if none of those are present.
fn parse_client_header(
    header_version: Option<TypedHeader<ProtocolVersion>>,
    query_version: Option<ProtocolVersion>,
) -> Option<semver::Version> {
    // query has precedence
    if let Some(ProtocolVersion(client_version)) = query_version {
        metrics::request::params::inc_client_version_in_query();
        Some(client_version)
    } else if let Some(TypedHeader(ProtocolVersion(client_version))) = header_version {
        metrics::request::params::inc_client_version_in_header();
        Some(client_version)
    } else {
        None
    }
}

/// Creates a `Router` with a single `/oprf` route.
///
/// The clients will upgrade their connection via the web-socket upgrade protocol. Axum basically supports HTTP/1.1 and HTTP/2.0 web-socket connections, therefore we accept connections with `any`.
///
/// If you want to enable HTTP/2.0, you either have to do it by hand or by calling `axum::serve`, which enabled HTTP/2.0 by default. Have a look at [Axum's HTTP2.0 example](https://github.com/tokio-rs/axum/blob/aeff16e91af6fa76efffdee8f3e5f464b458785b/examples/websockets-http2/src/main.rs#L57).
pub fn routes<ReqAuth: for<'de> Deserialize<'de> + Send + 'static>(
    args: OprfModuleState<ReqAuth>,
) -> Router {
    Router::new()
        .route("/oprf", any(oprf_ws_handler))
        .with_state(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_id_query_is_optional() -> Result<(), Box<dyn std::error::Error>> {
        let parse = |uri: &str| -> Result<Option<Uuid>, Box<dyn std::error::Error>> {
            Ok(Query::<RequestIdQuery>::try_from_uri(&uri.parse()?)?.request_id)
        };
        let id = Uuid::new_v4();
        assert_eq!(
            parse(&format!("/oprf?version=1.0.0&request_id={id}"))?,
            Some(id)
        );
        assert_eq!(parse("/oprf?version=1.0.0")?, None);
        assert_eq!(parse("/oprf?request_id=abc").ok(), None);
        Ok(())
    }
}
