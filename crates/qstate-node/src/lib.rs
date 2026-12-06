//! qstate lab network: the `coordinator`, `node` and `lab` roles of the `qstate-node` binary.
//!
//! **Experimental research software. Not audited. Not production-certified.** This crate runs the
//! protocol of `examples/distributed_demo.rs` over real HTTP so external engineers can configure a
//! network, drive it, attack it (simulated) and measure it:
//!
//! * [`node`]: one committee member. Evolving key (Layer A), custody shares of every member's seed
//!   with HJKY refresh (Layer B), crash / recovery, simulated compromise (metadata only).
//! * [`coordinator`]: drives setup, timed refresh, rotation every `K` refreshes, `t`-of-`n`
//!   transaction authorization applied to `qstate::chain::Ledger`, crash / recover / compromise,
//!   metrics and events. It never receives a secret share, seed or signing key.
//! * [`lab`]: coordinator + `n` nodes in one process over localhost HTTP.
//! * [`api`]: the public REST API (`/api/v1`, described by `docs/api/openapi.yaml`) and SSE events.
//! * [`net`]: the internal HTTP client with latency, jitter and loss injection and per-message-kind
//!   byte counters.
//! * [`adversary`]: the simulated mobile adversary; every result is labelled
//!   [`adversary::SIMULATED_LABEL`].
//! * [`evaljobs`]: evaluation runs from the API (`qstate-eval` child processes) and report downloads.
//!
//! Lab simplifications (stated, not hidden): internal links are plaintext HTTP and the sender field
//! is trusted as if authenticated (a deployment needs authenticated, encrypted post-quantum
//! channels, not provided); custody refresh is not verifiable (gap G2, honest dealers assumed);
//! erasure is best effort, and the HTTP stack keeps its own copies of message bodies (gap G3).
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod adversary;
pub mod api;
pub mod config;
pub mod coordinator;
pub mod evaljobs;
pub mod events;
pub mod lab;
pub mod log;
pub mod metrics;
pub mod net;
pub mod node;
pub mod secret_hex;
pub mod util;
pub mod wire;
pub mod workload;

pub use config::LabConfig;
pub use coordinator::{Coordinator, Mode};
pub use lab::{Lab, LabOptions};
