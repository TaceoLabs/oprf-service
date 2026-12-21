//! Handles session management of the client.
//!
//! See [`init_sessions`] and [`finish_sessions`] for more information.

use std::collections::HashMap;

use crate::NodeError;
use crate::ws::WebSocketSession;

use futures::stream::{FuturesUnordered, StreamExt};
use http::Uri;
use oprf_core::ddlog_equality::shamir::{
    DLogCommitmentsShamir, DLogProofShareShamir, PartialDLogCommitmentsShamir,
};
use oprf_types::{
    Curve, ShareEpoch,
    api::{OprfRequest, OprfResponse},
    crypto::{OprfPublicKey, PartyId},
};
use serde::Serialize;
use tracing::instrument;
use uuid::Uuid;

use crate::Connector;

/// Holds the active OPRF sessions with multiple nodes.
#[derive(Default)]
pub struct OprfSessions {
    pub(super) ws: Vec<WebSocketSession>,
    pub(super) party_ids: Vec<PartyId>,
    pub(super) commitments: Vec<PartialDLogCommitmentsShamir<Curve>>,
    pub(super) oprf_public_keys: Vec<OprfPublicKey>,
    pub(super) epoch: ShareEpoch,
}

impl OprfSessions {
    /// Creates an empty [`OprfSessions`] with preallocated capacity.
    ///
    fn with_capacity(epoch: ShareEpoch, capacity: usize) -> Self {
        Self {
            epoch,
            ws: Vec::with_capacity(capacity),
            party_ids: Vec::with_capacity(capacity),
            commitments: Vec::with_capacity(capacity),
            oprf_public_keys: Vec::with_capacity(capacity),
        }
    }

    /// Adds a node's response to the sessions.
    fn push(&mut self, ws: WebSocketSession, response: OprfResponse) -> Result<(), String> {
        let OprfResponse {
            commitments,
            party_id,
            oprf_pub_key_with_epoch,
        } = response;
        if let Some(position) = self
            .party_ids
            .iter()
            .position(|hay| *hay == response.party_id)
        {
            return Err(self.ws[position].service.clone());
        }
        self.ws.push(ws);
        self.party_ids.push(party_id);
        self.commitments.push(commitments);
        self.oprf_public_keys.push(oprf_pub_key_with_epoch.key);
        Ok(())
    }

    /// Returns the number of sessions currently stored.
    const fn len(&self) -> usize {
        self.ws.len()
    }

    /// Sorts the sessions, party IDs and commitments by party ID in ascending order.
    fn sort_by_party_id(&mut self) {
        let mut combined = self
            .ws
            .drain(..)
            .zip(self.party_ids.drain(..))
            .zip(self.commitments.drain(..))
            .zip(self.oprf_public_keys.drain(..))
            .map(|(((ws, party_id), commitments), oprf_public_key)| {
                (ws, party_id, commitments, oprf_public_key)
            })
            .collect::<Vec<_>>();
        combined.sort_by_key(|(_, party_id, _, _)| *party_id);
        for (ws, party_id, commitments, oprf_public_key) in combined {
            self.ws.push(ws);
            self.party_ids.push(party_id);
            self.commitments.push(commitments);
            self.oprf_public_keys.push(oprf_public_key);
        }
    }
}

/// Tries to establish a web-socket connection to the given service. On success sends the provided `req` to the service and reads the [`OprfResponse`].
///
/// Returns the [`WebSocketSession`] and the response on success.
#[instrument(level = "trace", skip(req, connector))]
async fn init_session<Auth: Serialize>(
    service: Uri,
    request_id: Uuid,
    req: OprfRequest<Auth>,
    connector: Connector,
) -> Result<(WebSocketSession, OprfResponse), NodeError> {
    let mut session = WebSocketSession::new(service, request_id, connector).await?;
    session.send(req).await?;
    let response = session.read::<OprfResponse>().await?;
    Ok((session, response))
}

/// Write the `req` request to the provided [`WebSocketSession`].
///
/// On success, returns the parsed [`DLogProofShareShamir`].
#[instrument(level = "trace", skip_all)]
async fn finish_session(
    mut session: WebSocketSession,
    req: DLogCommitmentsShamir<Curve>,
) -> Result<DLogProofShareShamir<Curve>, NodeError> {
    session.send(req).await?;
    let resp = session.read().await?;
    Ok(resp)
}

/// Completes all OPRF sessions in parallel by sending the provided [`DLogCommitmentsShamir`] to the open sessions.
///
/// **Important:**
/// - These must be the *same parties* that were used during the initial
///   `init_sessions` call.
/// - The order of the sessions matters: we return responses in the order provided and they need to match the original session list. This is crucial because Lagrange coefficients are computed in the meantime, and they need to match the shares obtained earlier.
///
/// Fails fast if any single request errors.
#[instrument(level = "debug", skip_all)]
pub async fn finish_sessions(
    sessions: OprfSessions,
    req: DLogCommitmentsShamir<Curve>,
) -> Result<Vec<DLogProofShareShamir<Curve>>, NodeError> {
    futures::future::try_join_all(
        sessions
            .ws
            .into_iter()
            .map(|service| finish_session(service, req.clone())),
    )
    .await
}

/// Initializes new OPRF sessions by opening a web-socket at `/api/{module}/oprf` on a list of nodes, collecting responses until the given `threshold` is met.
///
/// Nodes are queried concurrently. Errors from some services are logged and ignored, unless they prevent reaching the threshold.
///
/// Returns a [`OprfSessions`] ready to be finalized with [`finish_sessions`].
#[instrument(level = "debug", skip_all)]
pub async fn init_sessions<OprfRequestAuth: Clone + Serialize + 'static>(
    request_id: Uuid,
    oprf_services: &[Uri],
    threshold: usize,
    req: OprfRequest<OprfRequestAuth>,
    connector: Connector,
) -> Result<OprfSessions, Vec<NodeError>> {
    let mut futures: FuturesUnordered<_> = oprf_services
        .iter()
        .map(|service| {
            let connector = connector.clone();
            let req = req.clone();
            let service = service.to_owned();
            async move {
                init_session(service.clone(), request_id, req, connector)
                    .await
                    .map_err(|err| (service, err))
            }
        })
        .collect();
    let mut epoch_session_map = HashMap::new();
    let mut session_errors = Vec::new();
    while let Some(result) = futures.next().await {
        match result {
            Ok((session, resp)) => {
                let epoch = resp.oprf_pub_key_with_epoch.epoch;
                let epoch_session = epoch_session_map
                    .entry(epoch)
                    .or_insert_with(|| OprfSessions::with_capacity(epoch, threshold));
                tracing::debug!("received session for epoch: {epoch}");
                let service = session.service.clone();
                if let Err(duplicate_service) = epoch_session.push(session, resp) {
                    tracing::warn!("{duplicate_service} and {service} send same Party ID!");
                    continue;
                }
                if epoch_session.len() == threshold {
                    let mut chosen_sessions = std::mem::take(epoch_session);
                    chosen_sessions.sort_by_party_id();
                    tracing::debug!(
                        "Initiated sessions {} with epoch {}",
                        chosen_sessions.len(),
                        chosen_sessions.epoch
                    );
                    return Ok(chosen_sessions);
                }
            }
            Err((service, err)) => {
                // we very much expect certain services to return an error therefore we do not log at warn/error level.
                tracing::debug!(
                    %err,
                    "got error response from {:?}",
                    service
                        .authority()
                        .map_or_else(|| "unknown service".to_owned(), ToString::to_string)
                );
                session_errors.push(err);
            }
        }
    }

    if epoch_session_map.is_empty() {
        tracing::debug!("could not get a single session!");
    } else {
        tracing::debug!("could not get enough sessions. I got the following sessions:");
        #[allow(
            clippy::iter_over_hash_type,
            reason = "HashMap iter only used for logging + error construction"
        )]
        for (epoch, sessions) in epoch_session_map {
            tracing::debug!("got for epoch {epoch} {} sessions", sessions.len());

            // As we collapse each session into the epoch_session_map we need to add an EpochMismatch instance per session, otherwise the aggregate_error function will not work
            for _ in sessions.party_ids {
                session_errors.push(NodeError::EpochMismatch(epoch));
            }
        }
    }
    Err(session_errors)
}

#[cfg(test)]
mod tests {
    use axum::{
        Router,
        extract::{WebSocketUpgrade, ws::WebSocket},
        response::IntoResponse,
        routing::any,
    };
    use axum_test::{TestServer, TestServerBuilder};
    use http::Uri;
    use oprf_core::{
        ciphersuite::Ciphersuite as _,
        ddlog_equality::shamir::{DLogSessionShamir, DLogShareShamir},
    };
    use oprf_types::{
        Curve, ShareEpoch,
        api::{OprfPublicKeyWithEpoch, OprfResponse},
        crypto::{OprfPublicKey, PartyId},
    };
    use uuid::Uuid;

    use crate::{OprfSessions, ws::WebSocketSession};

    fn ws_handler<C, Fut>(ws: WebSocketUpgrade, callback: C) -> impl IntoResponse
    where
        C: FnOnce(WebSocket) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        ws.on_upgrade(callback)
    }

    async fn panic_on_message(mut socket: WebSocket) {
        let _ = socket.recv().await;
        panic!("Should not be called")
    }

    fn mock_server<C, Fut>(callback: C) -> (TestServer, Uri)
    where
        C: FnOnce(WebSocket) -> Fut + Send + Sync + 'static + Clone,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let test_server = TestServerBuilder::new()
            .http_transport()
            .build(Router::new().route(
                "/api/test/oprf",
                any(
                    move |webscoket_upgrade| async move { ws_handler(webscoket_upgrade, callback) },
                ),
            ));
        let address = test_server
            .server_address()
            .expect("Must be there")
            .to_string()
            .replacen("http", "ws", 1);
        // remove trailing '/'
        let address = if let Some(prefix) = address.strip_suffix("/") {
            prefix.to_string()
        } else {
            address
        };
        (
            test_server,
            format!("{address}/api/test/oprf")
                .parse()
                .expect("Is valid URI"),
        )
    }

    fn oprf_response_with_party_id(id: u16) -> OprfResponse {
        OprfResponse {
            commitments: DLogSessionShamir::partial_commitments(
                Curve::generator() * rand::random::<ark_babyjubjub::Fr>(),
                DLogShareShamir::<Curve>::new(rand::random::<ark_babyjubjub::Fr>()),
                &mut rand::thread_rng(),
            )
            .1,
            party_id: PartyId::new(id).expect("is a party id"),
            oprf_pub_key_with_epoch: OprfPublicKeyWithEpoch {
                key: OprfPublicKey::from(rand::random::<ark_babyjubjub::EdwardsAffine>()),
                epoch: ShareEpoch::default(),
            },
        }
    }

    #[test]
    fn a_response_with_the_party_id_u16_max_does_not_decode() {
        let with_party_id = |id: u16| {
            let mut response = ciborium::Value::serialized(&oprf_response_with_party_id(0))
                .expect("can encode a response");
            for (name, value) in response.as_map_mut().expect("a response is a map") {
                if name.as_text() == Some("party_id") {
                    *value = ciborium::Value::from(id);
                }
            }
            response.deserialized::<OprfResponse>()
        };

        with_party_id(u16::MAX - 1).expect("the largest party id decodes");
        with_party_id(u16::MAX).expect_err("u16::MAX is not a party id");
    }

    #[tokio::test]
    async fn test_reject_duplicate_party_id() {
        let (_test_server, should_address) = mock_server(panic_on_message);

        let websocket_session0 = WebSocketSession::new(
            should_address.clone(),
            Uuid::new_v4(),
            tokio_tungstenite::Connector::Plain,
        )
        .await
        .expect("Can open websocket-session");

        let websocket_session1 = WebSocketSession::new(
            should_address.clone(),
            Uuid::new_v4(),
            tokio_tungstenite::Connector::Plain,
        )
        .await
        .expect("Can open websocket-session");

        let mut oprf_sessions = OprfSessions::with_capacity(ShareEpoch::default(), 2);

        oprf_sessions
            .push(websocket_session0, oprf_response_with_party_id(0))
            .expect("Should work");

        let is_address = oprf_sessions
            .push(websocket_session1, oprf_response_with_party_id(0))
            .expect_err("Should not work");
        assert_eq!(
            is_address,
            should_address
                .authority()
                .expect("Has an authority")
                .to_string()
        );
    }
}
