//! Artifact scanner: directory walker, pattern matching, multi-factor scoring, deletion.

pub mod active_lease;
pub(crate) mod cargo_profile;
pub mod compression;
pub mod coverage;
pub mod decision_record;
pub mod deletion;
pub mod engine;
pub mod events;
pub mod index;
pub(crate) mod installed_programs;
pub mod log_truncator;
pub mod merkle;
pub mod patterns;
pub mod planner;
pub mod prescan_cursor;
pub mod protection;
pub mod quarantine;
pub mod regret;
pub(crate) mod rustc_incremental;
pub mod scoring;
pub mod source_roots;
pub mod walker;
