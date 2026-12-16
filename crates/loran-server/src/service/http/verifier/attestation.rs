//! Optional hardware-backed admission for operator-selected managed workloads.
//! The host supplies a concrete appraiser and authenticated deployment policy.
mod identity;
mod ledger;
pub mod live;
mod profile;
pub mod provider;
mod slots;
