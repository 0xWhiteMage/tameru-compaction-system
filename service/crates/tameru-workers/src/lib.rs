//! Tameru service-plane worker pool.
//!
//! Spawns `python -I -B run_worker.py --engine-src <verified tree>`
//! per tenant with a scrubbed environment, empty temp CWD, OS-level
//! confinement (Windows Job Object memory cap; unix process group +
//! `RLIMIT_AS` + cgroup detection), identity handshake, correlation-id
//! echo checks, timeout kill/restart, bounded queue, spawn-rate
//! limiting, poison refusal, the fail-closed CommitRequest re-check,
//! durable op-log session rehydration and per-session `set_auth`.

pub mod commit;
pub mod job;
pub mod pool;

pub use commit::{commit_request, CommitReject, CommitRequestWire};
pub use pool::{
    compute_bundle_digest, CommittedOp, ExpectedIdentity, OpKind, Pool, PoolError, PrepareOutcome,
    SessionIdentity, SessionTip, WorkerConfig,
};
