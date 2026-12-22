//! System-level tuning that complements sbh's own controls.
//!
//! sbh already runs its daemon at low CPU/IO priority, but the worst
//! interactive-latency problems on busy build hosts come from *kernel* writeback
//! behavior that no per-process nice/ionice can fix. This module models the
//! cross-platform tuning sbh can recommend and (when invoked with privilege)
//! apply on the operator's behalf.
//!
//! - [`writeback`] — kernel dirty-page (writeback) limit sizing and assessment.
//! - [`bandwidth`] — device write-bandwidth estimation used to size the limits.
//! - [`btrfs`] — volumes whose automatic chunk reclaim can stall every writer.
//!
//! The platform-specific reads/writes (`/proc/sys/vm`, `/sys/block`,
//! `/etc/sysctl.d`) live behind the PAL; [`btrfs`] takes the sysfs directory as
//! an argument. Everything here is unit-tested on every target.

pub mod bandwidth;
pub mod btrfs;
pub mod writeback;
