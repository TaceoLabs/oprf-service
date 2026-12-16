//! Metrics definitions for the OPRF key-gen service.
//!
//! This module defines all metrics keys used by the key-gen node and
//! provides a helper [`describe_metrics`] to set metadata for
//! each metric using the `metrics` crate.
//!
//! # Metrics key schema
//!
//! Every metric emitted by this crate follows the schema
//!
//! ```text
//! taceo.oprf.key_gen.lib.METRICS_KEY
//! ```
//!
//! where `lib` is the sub-project slot reserved for keys emitted by this crate. Keys are
//! built with the `oprf_metrics_key!` macro instead of being hand-written, so the schema
//! stays enforced.

macro_rules! oprf_metrics_key {
    ($key:expr) => {
        concat!("taceo.oprf.key_gen.lib.", $key)
    };
}

/// Describe all metrics used by the service.
///
/// This calls the `describe_*` functions from the `metrics` crate to set metadata on the different metrics.
pub fn describe_metrics() {
    sessions::describe_metrics();
    reconcile::describe_metrics();
}

pub(crate) mod sessions {
    const METRIC_SESSION_COUNTER: &str = oprf_metrics_key!("sessions");

    const ATTR_TYPE_SESSION: &str = "type";
    const ATTR_SESSION_STARTED: &str = "started";
    const ATTR_SESSION_REGISTERED: &str = "registered";
    const ATTR_SESSION_ABORTED: &str = "aborted";

    const METRIC_SESSIONS_FOLLOWED: &str = oprf_metrics_key!("sessions.followed");

    pub(super) fn describe_metrics() {
        metrics::describe_counter!(
            METRIC_SESSION_COUNTER,
            metrics::Unit::Count,
            "Number of sessions of the registry this node started, saw registered or saw aborted"
        );

        metrics::describe_gauge!(
            METRIC_SESSIONS_FOLLOWED,
            metrics::Unit::Count,
            "Number of active sessions this node takes part in"
        );
    }

    pub(crate) fn reset_followed() {
        metrics::gauge!(METRIC_SESSIONS_FOLLOWED).set(0);
    }

    pub(crate) fn started() {
        metrics::counter!(METRIC_SESSION_COUNTER, ATTR_TYPE_SESSION => ATTR_SESSION_STARTED)
            .increment(1);
        metrics::gauge!(METRIC_SESSIONS_FOLLOWED).increment(1);
    }

    pub(crate) fn registered() {
        metrics::counter!(METRIC_SESSION_COUNTER, ATTR_TYPE_SESSION => ATTR_SESSION_REGISTERED)
            .increment(1);
        metrics::gauge!(METRIC_SESSIONS_FOLLOWED).decrement(1);
    }

    pub(crate) fn aborted() {
        metrics::counter!(METRIC_SESSION_COUNTER, ATTR_TYPE_SESSION => ATTR_SESSION_ABORTED)
            .increment(1);
        metrics::gauge!(METRIC_SESSIONS_FOLLOWED).decrement(1);
    }
}

pub(crate) mod reconcile {
    const METRIC_RECONCILIATION_COUNTER: &str = oprf_metrics_key!("reconciliations");

    const ATTR_RESULT: &str = "result";
    const ATTR_RESULT_OK: &str = "ok";
    const ATTR_RESULT_FAILED: &str = "failed";

    pub(super) fn describe_metrics() {
        metrics::describe_counter!(
            METRIC_RECONCILIATION_COUNTER,
            metrics::Unit::Count,
            "Number of times this node compared its sessions with the registry"
        );
    }

    pub(crate) fn inc_ok() {
        metrics::counter!(METRIC_RECONCILIATION_COUNTER, ATTR_RESULT => ATTR_RESULT_OK)
            .increment(1);
    }

    pub(crate) fn inc_failed() {
        metrics::counter!(METRIC_RECONCILIATION_COUNTER, ATTR_RESULT => ATTR_RESULT_FAILED)
            .increment(1);
    }
}
