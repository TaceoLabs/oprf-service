//! The `TwoHashDH` OPRF construction.

// TODO: move the other TwoHashDH modules (`ciphersuite`, `babyjubjub`, `oprf`, `dlog_equality`, `ddlog_equality`, `shamir`) into this module.

#[cfg(feature = "server")]
pub mod keygen;
