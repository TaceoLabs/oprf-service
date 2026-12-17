use axum::{Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::post};
use axum_test::TestServer;
use taceo_oprf::types::{
    OprfKeyId,
    api::{
        OprfRequest,
        remote_authenticator::{RemoteAuthAccepted, RemoteAuthRejected},
    },
};
use url::Url;

use crate::node_setup::{ConfigurableTestRequestAuth, INVALID_AUTH_CODE, INVALID_AUTH_MSG};

/// A remote authenticator that accepts requests for the contained OPRF key ids, like
/// [`crate::node_setup::ConfigurableTestAuthenticator`].
pub struct TestRemoteAuthenticator {
    server: TestServer,
}

impl TestRemoteAuthenticator {
    #[must_use]
    pub fn start(accepted: Vec<OprfKeyId>) -> Self {
        let router = Router::new()
            .route("/authenticate", post(authenticate))
            .with_state(accepted);
        Self {
            server: TestServer::builder().http_transport().build(router),
        }
    }

    #[must_use]
    pub fn url(&self) -> Url {
        self.server
            .server_url("/authenticate")
            .expect("server has an address")
    }
}

async fn authenticate(
    State(accepted): State<Vec<OprfKeyId>>,
    Json(request): Json<OprfRequest<ConfigurableTestRequestAuth>>,
) -> impl IntoResponse {
    let ConfigurableTestRequestAuth(oprf_key_id) = request.auth;
    if accepted.contains(&oprf_key_id) {
        (StatusCode::OK, Json(RemoteAuthAccepted { oprf_key_id })).into_response()
    } else {
        let rejection = RemoteAuthRejected {
            code: INVALID_AUTH_CODE,
            reason: INVALID_AUTH_MSG.to_owned(),
        };
        (StatusCode::FORBIDDEN, Json(rejection)).into_response()
    }
}
