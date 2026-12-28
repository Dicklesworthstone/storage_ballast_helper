//! Daemon subsystem: main monitoring loop, service integration, signal handling,
//! self-monitoring, and multi-channel notifications.

pub mod attribution;
#[cfg(feature = "daemon")]
mod ballast_control;
#[cfg(feature = "daemon")]
mod ballast_release;
#[cfg(feature = "daemon")]
mod ballast_replenish;
#[cfg(feature = "daemon")]
mod ballast_reserve;
#[cfg(feature = "daemon")]
pub mod compress_tier;
pub mod control;
pub mod coverage;
pub mod cpu_budget;
#[cfg(feature = "daemon")]
mod discovery;
#[cfg(feature = "daemon")]
pub mod filesystem_reclaim;
#[cfg(feature = "daemon")]
pub mod inode_reclaim;
#[cfg(feature = "daemon")]
pub mod loop_main;
pub mod metrics;
pub mod mount_controller;
pub mod notifications;
pub mod policy;
#[cfg(feature = "daemon")]
pub mod predictive_reclaim;
#[cfg(feature = "daemon")]
mod pressure_notifications;
#[cfg(feature = "daemon")]
pub mod process_io_history;
#[cfg(feature = "daemon")]
mod quota_notifications;
#[cfg(feature = "daemon")]
pub mod ram_reclaim;
#[cfg(feature = "daemon")]
pub mod rch_staging;
#[cfg(feature = "daemon")]
mod recovery_probe;
#[cfg(feature = "daemon")]
mod root_access;
#[cfg(feature = "daemon")]
pub mod scan_now;
pub mod self_monitor;
pub mod service;
#[cfg(feature = "daemon")]
pub mod signals;
mod state_writer;
#[cfg(unix)]
pub mod stderr_cap;
#[cfg(feature = "daemon")]
pub mod target_tier;
