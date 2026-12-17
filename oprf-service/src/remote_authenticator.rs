//! An [`OprfRequestAuthenticator`] that delegates authentication to a remote authenticator, a
//! separate HTTP service. The wire format is described in
//! [`oprf_types::api::remote_authenticator`].
//!
//! # Deploying a remote module
//!
//! - The module accepts only JSON websocket frames, because the node forwards the client's auth
//!   untouched and cannot convert CBOR to JSON for types that serialize differently in the two.
//!   A CBOR frame closes with `CORRUPTED_MESSAGE` without calling the remote authenticator. Set
//!   `version_req` to the first `taceo-oprf-client` version that sends JSON, so older clients get
//!   a version error instead.
//! - The auth passes through a [`serde_json::Value`], which rounds integers beyond the 64-bit
//!   range to `f64`. Auth types must encode such numbers as strings.
//! - `ws_max_message_size` must fit the auth as JSON.

use std::{ops::RangeInclusive, time::Duration, time::Instant};

use async_trait::async_trait;
use backon::{ExponentialBuilder, Retryable as _};
use eyre::Context as _;
use oprf_types::{
    OprfKeyId,
    api::{
        CloseFrameMessage, OprfRequest, OprfRequestAuthenticator, OprfRequestAuthenticatorError,
        oprf_error_codes,
        remote_authenticator::{RemoteAuthAccepted, RemoteAuthRejected},
    },
    close_frame_message,
};
use reqwest::StatusCode;
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use url::Url;

use crate::metrics;

/// The close codes a remote authenticator may reject requests with.
const AUTH_ERROR_CODES: RangeInclusive<u16> = 4500..=4999;

/// The configuration of a [`RemoteAuthenticator`].
#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct RemoteAuthenticatorConfig {
    /// The complete URL of the module's endpoint, used as is.
    pub url: Url,
    /// How long one request may take, connecting included.
    ///
    /// Defaults to `10 s`.
    #[serde(default = "RemoteAuthenticatorConfig::default_timeout")]
    #[serde(with = "jiff::fmt::serde::unsigned_duration::friendly::compact::required")]
    pub timeout: Duration,
    /// How long connecting may take.
    ///
    /// Defaults to `1 s`.
    #[serde(default = "RemoteAuthenticatorConfig::default_connect_timeout")]
    #[serde(with = "jiff::fmt::serde::unsigned_duration::friendly::compact::required")]
    pub connect_timeout: Duration,
    /// How to retry requests that did not reach the remote authenticator.
    #[serde(default)]
    pub retry: RetryConfig,
    /// Whether the module also serves the delegate route, which runs the OPRF with all nodes on
    /// behalf of a client.
    ///
    /// Defaults to `false`.
    #[serde(default)]
    pub delegate: bool,
}

/// Exponential backoff for requests that could not connect.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct RetryConfig {
    /// The delay before the first retry, which doubles with every further retry.
    ///
    /// Defaults to `250 ms`.
    #[serde(with = "jiff::fmt::serde::unsigned_duration::friendly::compact::required")]
    pub min_delay: Duration,
    /// The longest delay between retries.
    ///
    /// Defaults to `2 s`.
    #[serde(with = "jiff::fmt::serde::unsigned_duration::friendly::compact::required")]
    pub max_delay: Duration,
    /// The number of retries.
    ///
    /// Defaults to `3`.
    pub max_times: usize,
}

/// The client's auth, forwarded to the remote authenticator untouched.
///
/// Only deserializes from human-readable formats, so a remote module refuses CBOR frames.
#[derive(Clone, Serialize)]
#[serde(transparent)]
pub struct RemoteAuth(serde_json::Value);

/// Authenticates OPRF requests with a remote authenticator.
pub struct RemoteAuthenticator {
    module: String,
    client: reqwest::Client,
    url: Url,
    retry: ExponentialBuilder,
}

/// What the remote authenticator decided about a request.
enum AuthenticatorResult {
    Accepted(OprfKeyId),
    Rejected {
        code: u16,
        reason: CloseFrameMessage,
    },
    Overloaded,
}

impl RemoteAuthenticatorConfig {
    /// A configuration for `url` with all defaults.
    #[must_use]
    pub fn with_default_values(url: Url) -> Self {
        Self {
            url,
            timeout: Self::default_timeout(),
            connect_timeout: Self::default_connect_timeout(),
            retry: RetryConfig::default(),
            delegate: false,
        }
    }

    /// The longest one authentication can take, retries included.
    #[must_use]
    pub fn max_duration(&self) -> Duration {
        let retries = u32::try_from(self.retry.max_times).unwrap_or(u32::MAX);
        (self.connect_timeout + self.retry.max_delay)
            .saturating_mul(retries)
            .saturating_add(self.timeout)
    }

    const fn default_timeout() -> Duration {
        Duration::from_secs(10)
    }

    const fn default_connect_timeout() -> Duration {
        Duration::from_secs(1)
    }
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            min_delay: Duration::from_millis(250),
            max_delay: Duration::from_secs(2),
            max_times: 3,
        }
    }
}

impl From<serde_json::Value> for RemoteAuth {
    fn from(value: serde_json::Value) -> Self {
        Self(value)
    }
}

impl<'de> Deserialize<'de> for RemoteAuth {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if !deserializer.is_human_readable() {
            return Err(D::Error::custom("remote modules accept only JSON"));
        }
        serde_json::Value::deserialize(deserializer).map(Self)
    }
}

impl RemoteAuthenticator {
    /// Creates the authenticator of `module`, which labels its logs and metrics.
    ///
    /// # Errors
    /// Returns an error if the HTTP client cannot be built.
    pub fn new(module: &str, config: RemoteAuthenticatorConfig) -> eyre::Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(config.timeout)
            .connect_timeout(config.connect_timeout)
            .build()?;
        let retry = ExponentialBuilder::default()
            .with_min_delay(config.retry.min_delay)
            .with_max_delay(config.retry.max_delay)
            .with_max_times(config.retry.max_times);
        Ok(Self {
            module: module.to_owned(),
            client,
            url: config.url,
            retry,
        })
    }
}

#[async_trait]
impl OprfRequestAuthenticator for RemoteAuthenticator {
    type RequestAuth = RemoteAuth;

    async fn authenticate(
        &self,
        request: &OprfRequest<Self::RequestAuth>,
    ) -> Result<OprfKeyId, OprfRequestAuthenticatorError> {
        let start = Instant::now();
        let result = self.request_with_retries(request).await;
        metrics::remote_auth::record_duration(&self.module, start.elapsed());
        match result {
            Ok(AuthenticatorResult::Accepted(oprf_key_id)) => {
                metrics::remote_auth::inc_accepted(&self.module);
                Ok(oprf_key_id)
            }
            Ok(AuthenticatorResult::Rejected { code, reason }) => {
                tracing::warn!(module = self.module, code, %reason, "remote authenticator rejected the request");
                metrics::remote_auth::inc_rejected(&self.module, code);
                Err(OprfRequestAuthenticatorError::with_message(code, reason))
            }
            Ok(AuthenticatorResult::Overloaded) => {
                tracing::warn!(module = self.module, "remote authenticator is overloaded");
                metrics::remote_auth::inc_unavailable(&self.module);
                Err(OprfRequestAuthenticatorError::with_message(
                    1013,
                    close_frame_message!("try again later"),
                ))
            }
            Err(err) => {
                tracing::error!(
                    module = self.module,
                    ?err,
                    "remote authenticator gave no answer"
                );
                metrics::remote_auth::inc_unavailable(&self.module);
                Err(OprfRequestAuthenticatorError::with_message(
                    1011,
                    close_frame_message!("authenticator unavailable"),
                ))
            }
        }
    }
}

impl RemoteAuthenticator {
    /// Retries only requests that could not connect: one that may have reached the remote
    /// authenticator is never sent again, as it may have side effects.
    async fn request_with_retries(
        &self,
        request: &OprfRequest<RemoteAuth>,
    ) -> eyre::Result<AuthenticatorResult> {
        (|| self.request(request))
            .retry(self.retry)
            .when(|err| {
                err.downcast_ref::<reqwest::Error>()
                    .is_some_and(reqwest::Error::is_connect)
            })
            .sleep(tokio::time::sleep)
            .notify(|err, delay| {
                metrics::remote_auth::inc_retries(&self.module);
                tracing::warn!(
                    module = self.module,
                    ?err,
                    ?delay,
                    "retrying the remote authenticator"
                );
            })
            .await
    }

    async fn request(
        &self,
        request: &OprfRequest<RemoteAuth>,
    ) -> eyre::Result<AuthenticatorResult> {
        let response = self
            .client
            .post(self.url.clone())
            .json(request)
            .send()
            .await?;
        let status = response.status();
        match status {
            StatusCode::OK => {
                let RemoteAuthAccepted { oprf_key_id } = response
                    .json()
                    .await
                    .with_context(|| format!("invalid answer with status {status}"))?;
                Ok(AuthenticatorResult::Accepted(oprf_key_id))
            }
            StatusCode::SERVICE_UNAVAILABLE => Ok(AuthenticatorResult::Overloaded),
            status if status.is_client_error() => {
                let body = response.bytes().await?;
                // Web frameworks answer requests they cannot parse with their own 4xx bodies.
                let rejection = match serde_json::from_slice(&body) {
                    Ok(RemoteAuthRejected { code, reason }) if AUTH_ERROR_CODES.contains(&code) => {
                        AuthenticatorResult::Rejected {
                            code,
                            reason: CloseFrameMessage::new_truncate(reason),
                        }
                    }
                    _ => AuthenticatorResult::Rejected {
                        code: oprf_error_codes::AUTH_FAILED,
                        reason: close_frame_message!("authenticator returned an error"),
                    },
                };
                Ok(rejection)
            }
            status => eyre::bail!("unexpected status {status}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::TcpListener as StdTcpListener,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use axum::{
        Router,
        body::Bytes,
        http::{HeaderMap, StatusCode, header},
        response::IntoResponse,
        routing::post,
    };
    use axum_test::TestServer;
    use oprf_core::ciphersuite::Ciphersuite as _;
    use oprf_types::{
        Curve, OprfKeyId,
        api::{OprfRequest, OprfRequestAuthenticatorError},
    };
    use parking_lot::Mutex;
    use serde_json::{Value, json};
    use url::Url;
    use uuid::Uuid;

    use super::*;

    #[tokio::test]
    async fn accepts_with_returned_key_id() {
        let result = authenticate(answering(StatusCode::OK, acceptance())).await;

        assert_eq!(result, Ok(OprfKeyId::from(42u32)), "request not accepted");
    }

    #[tokio::test]
    async fn sends_the_request_as_json() {
        let received = Arc::new(Mutex::new(None));
        let captured = Arc::clone(&received);
        let router = Router::new().route(
            "/authenticate",
            post(move |headers: HeaderMap, body: Bytes| async move {
                *captured.lock() = Some((headers, body));
                json_answer(StatusCode::OK, &acceptance())
            }),
        );

        authenticate(router).await.expect("request accepted");

        let (headers, body) = received.lock().take().expect("request received");
        assert_eq!(
            headers
                .get(header::CONTENT_TYPE)
                .map(axum::http::HeaderValue::as_bytes),
            Some(b"application/json".as_slice()),
            "not sent as JSON"
        );
        let body: Value = serde_json::from_slice(&body).expect("body is JSON");
        let expected = serde_json::to_value(request()).expect("can serialize");
        assert_eq!(body, expected, "unexpected request body");
        assert_eq!(body["auth"], json!({"k": "v"}), "auth not forwarded as is");
    }

    #[tokio::test]
    async fn forwards_rejections() {
        let result = authenticate(answering(StatusCode::FORBIDDEN, rejection(4506, "nope"))).await;

        let expected = OprfRequestAuthenticatorError::with_message(
            4506,
            oprf_types::close_frame_message!("nope"),
        );
        assert_eq!(result, Err(expected), "rejection not forwarded");
    }

    #[tokio::test]
    async fn passes_on_only_auth_range_codes() {
        let rejected = oprf_error_codes::AUTH_FAILED;
        for (code, expected) in [
            (4499, rejected),
            (4500, 4500),
            (4999, 4999),
            (5000, rejected),
        ] {
            let result =
                authenticate(answering(StatusCode::FORBIDDEN, rejection(code, "nope"))).await;

            assert_eq!(
                result.map_err(|err| err.code()),
                Err(expected),
                "wrong close code for code {code}"
            );
        }
    }

    #[tokio::test]
    async fn truncates_long_reasons() {
        let reason = "x".repeat(200);
        let result = authenticate(answering(StatusCode::FORBIDDEN, rejection(4500, &reason))).await;

        let err = result.expect_err("request rejected");
        assert_eq!(err.code(), 4500, "wrong close code");
        assert!(err.message().len() <= 123, "reason not truncated");
        assert!(err.message().ends_with("..."), "truncation not marked");
    }

    #[tokio::test]
    async fn rejects_4xx_without_a_valid_rejection() {
        let answers = [
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Failed to deserialize the JSON body".to_owned(),
            ),
            (StatusCode::NOT_FOUND, String::new()),
            (StatusCode::FORBIDDEN, acceptance().to_string()),
        ];
        for (status, body) in answers {
            let router =
                Router::new().route("/authenticate", post(move || async move { (status, body) }));

            let err = authenticate(router).await.expect_err("request rejected");

            assert_eq!(
                err.code(),
                oprf_error_codes::AUTH_FAILED,
                "wrong close code for {status}"
            );
            assert_eq!(
                err.message(),
                "authenticator returned an error",
                "wrong reason for {status}"
            );
        }
    }

    #[tokio::test]
    async fn maps_503_to_try_again_later() {
        let result = authenticate(answering(StatusCode::SERVICE_UNAVAILABLE, json!({}))).await;

        assert_eq!(
            result.map_err(|err| err.code()),
            Err(1013),
            "wrong close code"
        );
    }

    #[tokio::test]
    async fn maps_other_answers_to_internal() {
        let answers = [
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                rejection(4500, "nope").to_string(),
            ),
            (StatusCode::OK, rejection(4500, "nope").to_string()),
            (StatusCode::OK, "{}".to_owned()),
            (StatusCode::OK, "not json".to_owned()),
        ];
        for (status, body) in answers {
            let router =
                Router::new().route("/authenticate", post(move || async move { (status, body) }));

            let err = authenticate(router).await.expect_err("request rejected");

            assert_eq!(err.code(), 1011, "wrong close code for {status}");
            assert_eq!(err.message(), "authenticator unavailable", "wrong reason");
        }
    }

    #[tokio::test]
    async fn maps_unreachable_authenticator_to_internal() {
        // Nothing listens on port 1.
        let url = Url::parse("http://127.0.0.1:1/authenticate").expect("is a URL");

        let result = authenticator(url).authenticate(&request()).await;

        assert_eq!(
            result.map_err(|err| err.code()),
            Err(1011),
            "request accepted"
        );
    }

    #[tokio::test]
    async fn does_not_retry_timeouts() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let router = Router::new().route(
            "/authenticate",
            post(move || async move {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(500)).await;
                json_answer(StatusCode::OK, &acceptance())
            }),
        );

        let result = authenticate(router).await;

        assert_eq!(
            result.map_err(|err| err.code()),
            Err(1011),
            "timeout not mapped"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "timed out request retried");
    }

    #[tokio::test]
    async fn retries_until_reachable() {
        let port = StdTcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("can find a free port")
            .port();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
                .await
                .expect("can bind the free port");
            axum::serve(listener, answering(StatusCode::OK, acceptance()))
                .await
                .expect("can serve");
        });
        let url = Url::parse(&format!("http://127.0.0.1:{port}/authenticate")).expect("is a URL");
        let mut config = test_config(url);
        config.retry.max_times = 5;

        let result = RemoteAuthenticator::new("test", config)
            .expect("can be created")
            .authenticate(&request())
            .await;

        assert_eq!(result, Ok(OprfKeyId::from(42u32)), "not retried");
    }

    #[test]
    fn max_duration_of_defaults_is_19_s() {
        let config = RemoteAuthenticatorConfig::with_default_values(
            Url::parse("http://auth/authenticate").expect("URL"),
        );

        assert_eq!(config.max_duration(), Duration::from_secs(19));
    }

    #[test]
    fn parses_config_with_defaults() {
        let config: RemoteAuthenticatorConfig =
            serde_json::from_value(json!({"url": "http://a/b", "timeout": "5s"}))
                .expect("can parse config");

        assert_eq!(config.url.as_str(), "http://a/b");
        assert_eq!(config.timeout, Duration::from_secs(5));
        assert_eq!(config.connect_timeout, Duration::from_secs(1));
        assert_eq!(config.retry.min_delay, Duration::from_millis(250));
        assert_eq!(config.retry.max_delay, Duration::from_secs(2));
        assert_eq!(config.retry.max_times, 3);
        assert!(!config.delegate, "delegate is not off by default");
    }

    #[test]
    fn remote_auth_rejects_non_human_readable_formats() {
        let request = OprfRequest {
            request_id: Uuid::nil(),
            blinded_query: Curve::generator(),
            auth: json!({"k": "v"}),
        };
        let mut cbor = Vec::new();
        ciborium::into_writer(&request, &mut cbor).expect("can encode CBOR");
        let json = serde_json::to_string(&request).expect("can encode JSON");

        let from_cbor = ciborium::from_reader::<OprfRequest<RemoteAuth>, _>(cbor.as_slice());
        let from_json = serde_json::from_str::<OprfRequest<RemoteAuth>>(&json);

        assert!(from_cbor.is_err(), "CBOR auth accepted");
        assert!(from_json.is_ok(), "JSON auth refused");
    }

    fn acceptance() -> Value {
        json!({ "oprf_key_id": OprfKeyId::from(42u32) })
    }

    fn rejection(code: u16, reason: &str) -> Value {
        json!({ "code": code, "reason": reason })
    }

    fn json_answer(status: StatusCode, body: &Value) -> impl IntoResponse + use<> {
        (
            status,
            [(header::CONTENT_TYPE, "application/json")],
            body.to_string(),
        )
    }

    fn answering(status: StatusCode, body: Value) -> Router {
        Router::new().route(
            "/authenticate",
            post(move || async move { json_answer(status, &body) }),
        )
    }

    async fn authenticate(router: Router) -> Result<OprfKeyId, OprfRequestAuthenticatorError> {
        let server = TestServer::builder().http_transport().build(router);
        let url = server
            .server_url("/authenticate")
            .expect("server has an address");
        authenticator(url).authenticate(&request()).await
    }

    fn authenticator(url: Url) -> RemoteAuthenticator {
        RemoteAuthenticator::new("test", test_config(url)).expect("can be created")
    }

    fn test_config(url: Url) -> RemoteAuthenticatorConfig {
        let mut config = RemoteAuthenticatorConfig::with_default_values(url);
        config.timeout = Duration::from_millis(200);
        config.connect_timeout = Duration::from_millis(100);
        config.retry.min_delay = Duration::from_millis(10);
        config.retry.max_delay = Duration::from_millis(50);
        config
    }

    fn request() -> OprfRequest<RemoteAuth> {
        OprfRequest {
            request_id: Uuid::nil(),
            blinded_query: Curve::generator(),
            auth: RemoteAuth::from(json!({"k": "v"})),
        }
    }
}
