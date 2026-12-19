//! Update orchestration for `sbh update`.
//!
//! Shares artifact resolution and verification logic with the installer
//! (`resolve_updater_artifact_contract`, `verify_artifact_supply_chain`)
//! so install and update paths cannot drift.

use std::cmp::Ordering;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::random;
use serde::Serialize;

mod backup_snapshot;
#[cfg(test)]
mod backup_tests;
mod binary_install;
mod execution_probe;
#[cfg(all(test, unix))]
mod transactional_tests;

#[cfg(test)]
use crate::core::hex_lower;
use crate::core::update_cache::{CachedUpdateMetadata, UpdateMetadataCache};

use super::{
    HostSpecifier, IntegrityDecision, ReleaseArtifactContract, ReleaseAssetLayout, ReleaseChannel,
    ReleaseLocator, ResolvedReleaseAsset, SigstorePolicy, VerificationMode,
    resolve_bundle_artifact_contract, resolve_updater_artifact_contract,
    sigstore_policy_and_probe_for_bundle, verify_artifact_supply_chain,
};

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Options controlling the update orchestration.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct UpdateOptions {
    /// Only check, do not apply.
    pub check_only: bool,
    /// Pinned version (e.g. "v0.2.1"). None = latest.
    pub pinned_version: Option<String>,
    /// Force re-download even when versions match.
    pub force: bool,
    /// Target install directory.
    pub install_dir: PathBuf,
    /// Skip integrity verification.
    pub no_verify: bool,
    /// Dry-run mode.
    pub dry_run: bool,
    /// Maximum number of backups to retain after update.
    pub max_backups: usize,
    /// Path to update metadata cache.
    pub metadata_cache_file: PathBuf,
    /// TTL for update metadata cache entries.
    pub metadata_cache_ttl: Duration,
    /// Force refresh of metadata cache before checking.
    pub refresh_cache: bool,
    /// Emit update notices/follow-up prompts in human output.
    pub notices_enabled: bool,
    /// Optional offline bundle manifest path for airgapped updates.
    pub offline_bundle_manifest: Option<PathBuf>,
}

/// A single backup snapshot of a previous binary version.
#[derive(Debug, Clone, Serialize)]
pub struct BackupSnapshot {
    /// Unique identifier (timestamp-based directory name).
    pub id: String,
    /// Version string from metadata, or "unknown".
    pub version: String,
    /// Unix timestamp when the backup was created.
    pub timestamp: u64,
    /// Path to the backed-up binary file.
    pub path: PathBuf,
    /// Size of the backed-up binary in bytes.
    pub binary_size: u64,
}

/// Result of a backup inventory scan.
#[derive(Debug, Clone, Serialize)]
pub struct BackupInventory {
    pub backups: Vec<BackupSnapshot>,
    pub backup_dir: PathBuf,
}

/// Result of a rollback operation.
#[derive(Debug, Clone, Serialize)]
pub struct RollbackResult {
    pub success: bool,
    pub snapshot_id: String,
    pub restored_version: String,
    pub install_path: PathBuf,
    pub error: Option<String>,
}

/// Result of a prune operation.
#[derive(Debug, Clone, Serialize)]
pub struct PruneResult {
    pub kept: usize,
    pub removed: usize,
    pub removed_ids: Vec<String>,
}

/// Structured report from an update check or apply.
#[derive(Debug, Clone, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct UpdateReport {
    pub current_version: String,
    pub target_version: Option<String>,
    pub update_available: bool,
    pub applied: bool,
    pub check_only: bool,
    pub dry_run: bool,
    pub artifact_url: Option<String>,
    pub notices_enabled: bool,
    pub install_path: Option<PathBuf>,
    pub backup_id: Option<String>,
    pub steps: Vec<UpdateStep>,
    pub success: bool,
    pub follow_up: Vec<String>,
    pub service_restart: Option<UpdateServiceRestart>,
}

/// A single step in the update sequence.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateStep {
    pub description: String,
    pub done: bool,
    pub error: Option<String>,
}

/// Status of the post-update service restart attempt.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpdateServiceRestartStatus {
    Restarted,
    Skipped,
    Failed,
}

/// Signature policy shared by release replacement and existing-binary installs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryTrustPolicy {
    /// Require the expected macOS Developer ID signature and team.
    Enforce,
    /// Honor the operator's explicit `--no-verify` override.
    BypassNoVerify,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct BinaryTrustCommandOutput {
    success: bool,
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

#[cfg(any(target_os = "macos", test))]
const MACOS_RELEASE_DEVELOPER_ID_AUTHORITY: &str =
    "Authority=Developer ID Application: Jeffrey Emanuel (AU8V2Z6NKY)";

#[cfg(any(target_os = "macos", test))]
const MACOS_RELEASE_TEAM_IDENTIFIER: &str = "TeamIdentifier=AU8V2Z6NKY";

/// Structured outcome for activating a freshly installed update in the service.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UpdateServiceRestart {
    pub service_type: String,
    pub scope: String,
    pub status: UpdateServiceRestartStatus,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl UpdateServiceRestart {
    #[must_use]
    pub fn restarted(service_type: impl Into<String>, scope: impl Into<String>) -> Self {
        let service_type = service_type.into();
        let scope = scope.into();
        Self {
            message: format!("Restarted {service_type} service ({scope} scope)"),
            service_type,
            scope,
            status: UpdateServiceRestartStatus::Restarted,
            error: None,
        }
    }

    #[must_use]
    pub fn skipped(
        service_type: impl Into<String>,
        scope: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        let service_type = service_type.into();
        let scope = scope.into();
        let reason = reason.into();
        Self {
            message: format!("Skipped {service_type} service restart ({scope} scope): {reason}"),
            service_type,
            scope,
            status: UpdateServiceRestartStatus::Skipped,
            error: None,
        }
    }

    #[must_use]
    pub fn failed(
        service_type: impl Into<String>,
        scope: impl Into<String>,
        error: impl Into<String>,
    ) -> Self {
        let service_type = service_type.into();
        let scope = scope.into();
        Self {
            message: format!("Restart {service_type} service ({scope} scope)"),
            service_type,
            scope,
            status: UpdateServiceRestartStatus::Failed,
            error: Some(error.into()),
        }
    }
}

impl UpdateReport {
    fn new(current_version: &str, check_only: bool, dry_run: bool, notices_enabled: bool) -> Self {
        Self {
            current_version: current_version.to_string(),
            target_version: None,
            update_available: false,
            applied: false,
            check_only,
            dry_run,
            artifact_url: None,
            notices_enabled,
            install_path: None,
            backup_id: None,
            steps: Vec::new(),
            success: false,
            follow_up: Vec::new(),
            service_restart: None,
        }
    }

    fn step_ok(&mut self, description: impl Into<String>) {
        self.steps.push(UpdateStep {
            description: description.into(),
            done: true,
            error: None,
        });
    }

    fn step_fail(&mut self, description: impl Into<String>, error: impl Into<String>) {
        self.steps.push(UpdateStep {
            description: description.into(),
            done: false,
            error: Some(error.into()),
        });
    }

    fn step_plan(&mut self, description: impl Into<String>) {
        self.steps.push(UpdateStep {
            description: description.into(),
            done: false,
            error: None,
        });
    }

    pub fn record_service_restart(&mut self, restart: UpdateServiceRestart) {
        match restart.status {
            UpdateServiceRestartStatus::Restarted | UpdateServiceRestartStatus::Skipped => {
                self.step_ok(restart.message.clone());
            }
            UpdateServiceRestartStatus::Failed => {
                self.step_fail(
                    restart.message.clone(),
                    restart
                        .error
                        .clone()
                        .unwrap_or_else(|| "service restart failed".to_string()),
                );
            }
        }
        self.service_restart = Some(restart);
    }
}

// ---------------------------------------------------------------------------
// Backup store
// ---------------------------------------------------------------------------

/// Manages the backup store directory for update rollbacks.
///
/// Each backup is a timestamped directory containing the binary and a
/// `backup.json` metadata file.
#[derive(Debug, Clone)]
pub struct BackupStore {
    dir: PathBuf,
}

impl BackupStore {
    /// Open backup store at the default location (`~/.local/share/sbh/backups/`).
    pub fn open_default() -> Self {
        Self::open(default_backup_dir())
    }

    /// Open backup store at a specific directory (useful for tests).
    pub fn open(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Directory used by this store.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Create a backup of the binary at `install_path`, tagged with `version`.
    pub fn create(
        &self,
        install_path: &Path,
        version: &str,
    ) -> std::result::Result<BackupSnapshot, String> {
        backup_snapshot::create(&self.dir, install_path, version)
    }

    /// List all backup entries, sorted newest-first.
    pub fn list(&self) -> Vec<BackupSnapshot> {
        let mut entries = Vec::new();

        let Ok(read_dir) = std::fs::read_dir(&self.dir) else {
            return entries;
        };

        for dir_entry in read_dir.flatten() {
            let entry_path = dir_entry.path();
            if !entry_path.is_dir() {
                continue;
            }
            let binary_path = entry_path.join("sbh");
            if !binary_path.exists() {
                continue;
            }

            let id = dir_entry.file_name().to_string_lossy().into_owned();
            let meta_path = entry_path.join("backup.json");

            if let Ok(meta_str) = std::fs::read_to_string(&meta_path)
                && let Ok(meta) = serde_json::from_str::<serde_json::Value>(&meta_str)
            {
                let version = meta
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let timestamp = meta
                    .get("timestamp")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let binary_size = meta
                    .get("binary_size")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);

                entries.push(BackupSnapshot {
                    id,
                    version,
                    timestamp,
                    binary_size,
                    path: binary_path,
                });
                continue;
            }

            // Fallback: no valid metadata file.
            let binary_size = std::fs::metadata(&binary_path).map_or(0, |m| m.len());
            entries.push(BackupSnapshot {
                id: id.clone(),
                version: "unknown".to_string(),
                timestamp: id.parse::<u64>().unwrap_or(0),
                binary_size,
                path: binary_path,
            });
        }

        entries.sort_by(|left, right| {
            right
                .timestamp
                .cmp(&left.timestamp)
                .then_with(|| right.id.cmp(&left.id))
        });
        entries
    }

    /// Build a full inventory with the store directory path.
    pub fn inventory(&self) -> BackupInventory {
        BackupInventory {
            backups: self.list(),
            backup_dir: self.dir.clone(),
        }
    }

    /// Roll back to the most recent backup, or a specific one by `backup_id`.
    pub fn rollback(
        &self,
        install_path: &Path,
        backup_id: Option<&str>,
    ) -> std::result::Result<RollbackResult, String> {
        let entries = self.list();
        if entries.is_empty() {
            return Err("no backups available for rollback".to_string());
        }

        let snap = if let Some(id) = backup_id {
            entries
                .iter()
                .find(|e| e.id == id)
                .ok_or_else(|| format!("backup '{id}' not found"))?
        } else {
            &entries[0]
        };

        if !snap.path.exists() {
            return Ok(RollbackResult {
                success: false,
                snapshot_id: snap.id.clone(),
                restored_version: snap.version.clone(),
                install_path: install_path.to_path_buf(),
                error: Some(format!("backup binary missing: {}", snap.path.display())),
            });
        }

        binary_install::install_with_validation(&snap.path, install_path, |candidate| {
            backup_snapshot::verify_staged(snap, candidate)
                .map_err(|error| format!("rollback snapshot verification failed: {error}"))
        })
        .map_err(|error| format!("failed to restore backup: {error}"))?;

        Ok(RollbackResult {
            success: true,
            snapshot_id: snap.id.clone(),
            restored_version: snap.version.clone(),
            install_path: install_path.to_path_buf(),
            error: None,
        })
    }

    /// Prune old backups, keeping only the `keep` most recent entries.
    pub fn prune(&self, keep: usize) -> std::result::Result<PruneResult, String> {
        let entries = self.list();
        let mut removed_ids = Vec::new();

        if entries.len() <= keep {
            return Ok(PruneResult {
                kept: entries.len(),
                removed: 0,
                removed_ids,
            });
        }

        for entry in &entries[keep..] {
            let entry_dir = self.dir.join(&entry.id);
            if entry_dir.exists() {
                std::fs::remove_dir_all(&entry_dir)
                    .map_err(|e| format!("failed to remove backup {}: {e}", entry.id))?;
                removed_ids.push(entry.id.clone());
            }
        }

        Ok(PruneResult {
            kept: keep,
            removed: removed_ids.len(),
            removed_ids,
        })
    }
}

/// Default backup directory.
fn default_backup_dir() -> PathBuf {
    std::env::var_os("HOME").map_or_else(
        || PathBuf::from("/var/lib/sbh/backups"),
        |home| PathBuf::from(home).join(".local/share/sbh/backups"),
    )
}

// ---------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------

/// Run the full update sequence and return a structured report.
#[allow(clippy::too_many_lines)]
pub fn run_update_sequence(opts: &UpdateOptions) -> UpdateReport {
    let current = current_version();
    let mut report = UpdateReport::new(
        &current,
        opts.check_only,
        opts.dry_run,
        opts.notices_enabled,
    );

    // Step 1: Resolve host platform.
    let host = match HostSpecifier::detect() {
        Ok(h) => {
            report.step_ok(format!("Detected platform: {}/{}", h.os, h.arch));
            h
        }
        Err(e) => {
            report.step_fail("Detect platform", e.to_string());
            return report;
        }
    };

    // Step 2: Resolve artifact contract (shared with installer) or offline bundle contract.
    let mut bundle_archive_path = None;
    let mut bundle_checksum_path = None;
    let mut bundle_sigstore_path = None;
    let contract = if let Some(bundle_manifest_path) = opts.offline_bundle_manifest.as_deref() {
        match resolve_bundle_artifact_contract(host, bundle_manifest_path) {
            Ok(resolution) => {
                report.step_ok(format!(
                    "Resolved offline bundle artifact: {}",
                    resolution.contract.asset_name()
                ));
                bundle_archive_path = Some(resolution.archive_path.clone());
                bundle_checksum_path = Some(resolution.checksum_path.clone());
                bundle_sigstore_path.clone_from(&resolution.sigstore_bundle_path);
                resolution.contract
            }
            Err(e) => {
                report.step_fail("Resolve offline bundle contract", e.to_string());
                return report;
            }
        }
    } else {
        match resolve_updater_artifact_contract(
            host,
            ReleaseChannel::Stable,
            opts.pinned_version.as_deref(),
        ) {
            Ok(c) => {
                report.step_ok(format!("Resolved artifact: {}", c.asset_name()));
                c
            }
            Err(e) => {
                report.step_fail("Resolve artifact contract", e.to_string());
                return report;
            }
        }
    };

    // Step 3: Resolve target version tag.
    let target = if opts.offline_bundle_manifest.is_some() {
        if opts.refresh_cache {
            report.step_ok("Ignored --refresh-cache in offline bundle mode");
        }

        let target_tag = match &contract.locator {
            ReleaseLocator::Tag(tag) => tag.clone(),
            ReleaseLocator::Latest => {
                report.step_fail(
                    "Resolve target version",
                    "offline bundle contract must pin a release tag",
                );
                return report;
            }
        };

        if let Some(pinned) = opts.pinned_version.as_deref() {
            let normalized = normalize_tag(pinned);
            if normalized != target_tag {
                report.step_fail(
                    "Resolve target version",
                    format!(
                        "offline bundle tag mismatch: requested '{normalized}', bundle provides '{target_tag}'"
                    ),
                );
                return report;
            }
        }

        TargetMetadata {
            target_tag,
            artifact_url: bundle_archive_path.as_ref().map_or_else(
                || String::from("<bundle-archive>"),
                |path| path.display().to_string(),
            ),
            source: TargetMetadataSource::OfflineBundle,
            bundle_archive_path,
            bundle_checksum_path,
            bundle_sigstore_path,
        }
    } else {
        let cache =
            UpdateMetadataCache::new(opts.metadata_cache_file.clone(), opts.metadata_cache_ttl);
        match resolve_target_metadata_with_cache(
            &contract,
            opts.pinned_version.as_deref(),
            &cache,
            opts.refresh_cache,
            SystemTime::now(),
            |release_contract| resolve_target_tag(release_contract, None),
        ) {
            Ok(target) => target,
            Err(e) => {
                report.step_fail("Resolve target version", e);
                return report;
            }
        }
    };

    match target.source {
        TargetMetadataSource::Pinned => {}
        TargetMetadataSource::Cache => {
            report.step_ok("Loaded update metadata from cache");
        }
        TargetMetadataSource::Network => {
            if opts.refresh_cache {
                report.step_ok("Refreshed update metadata from network");
            } else {
                report.step_ok("Fetched update metadata from network");
            }
        }
        TargetMetadataSource::OfflineBundle => {
            report.step_ok("Loaded update metadata from offline bundle");
        }
    }
    report.target_version = Some(target.target_tag.clone());
    report.artifact_url = Some(target.artifact_url.clone());
    report.step_ok(format!("Target version: {}", target.target_tag));

    // Step 3b: Resolve which published asset layout this release actually
    // uses (versioned tarball, legacy tarball, or raw binary + SHA256SUMS).
    // Guessing one name is how every v0.5.x updater 404'd.
    let (resolved_asset, online_signature) = if matches!(
        target.source,
        TargetMetadataSource::OfflineBundle
    ) {
        (None, OnlineSignature::Absent)
    } else {
        match fetch_release_asset_names(&contract, &target.target_tag) {
            Ok(names) => {
                let Some(asset) = contract.resolve_release_asset(&target.target_tag, &names) else {
                    report.step_fail(
                        "Resolve release asset",
                        format!(
                            "release {} publishes none of the asset layouts this updater understands ({} assets: {})",
                            target.target_tag,
                            names.len(),
                            names.join(", ")
                        ),
                    );
                    return report;
                };
                report.artifact_url = Some(
                    contract.asset_url_for_tag_and_name(&target.target_tag, &asset.asset_name),
                );
                report.step_ok(format!(
                    "Resolved release asset {} ({:?} layout, checksum from {})",
                    asset.asset_name, asset.layout, asset.checksum_name
                ));
                let signature = if names.contains(&asset.sigstore_bundle_name()) {
                    OnlineSignature::Published
                } else {
                    OnlineSignature::Absent
                };
                (Some(asset), signature)
            }
            Err(e) => {
                report.step_ok(format!(
                    "Release asset list unavailable ({e}); assuming {}",
                    contract.asset_name_for_tag(&target.target_tag)
                ));
                (None, OnlineSignature::Unknown)
            }
        }
    };

    // Step 4: Compare versions.
    let current_tag = format!("v{current}");
    match compare_release_tags(&current_tag, &target.target_tag) {
        Some(Ordering::Equal) if !opts.force => {
            report.update_available = false;
            report.step_ok(format!(
                "Already at {}, no update needed",
                target.target_tag
            ));
            report.success = true;
            return report;
        }
        Some(Ordering::Greater) if opts.pinned_version.is_none() => {
            report.update_available = false;
            report.step_ok(format!(
                "Latest available {} is older than current {current_tag}; no downgrade needed",
                target.target_tag
            ));
            report.success = true;
            return report;
        }
        _ => {}
    }
    report.update_available = true;
    let selection = match compare_release_tags(&current_tag, &target.target_tag) {
        Some(Ordering::Greater) => "Pinned downgrade selected",
        Some(Ordering::Equal) => "Forced reinstall selected",
        _ => "Update available",
    };
    report.step_ok(format!(
        "{selection}: {current_tag} -> {}",
        target.target_tag
    ));

    if opts.check_only {
        report.success = true;
        return report;
    }

    // Step 5: Determine install path.
    let install_path = opts.install_dir.join("sbh");
    report.install_path = Some(install_path.clone());

    if opts.dry_run {
        if matches!(target.source, TargetMetadataSource::OfflineBundle) {
            report.step_plan(format!(
                "Would use offline bundle artifact {}",
                target.artifact_url
            ));
        } else {
            report.step_plan(format!(
                "Would download {}",
                report
                    .artifact_url
                    .clone()
                    .unwrap_or_else(|| target.artifact_url.clone())
            ));
        }
        report.step_plan(format!("Would install to {}", install_path.display()));
        report.step_plan(format!(
            "Would verify integrity: {}",
            if opts.no_verify { "skip" } else { "sha256" }
        ));
        report.success = true;
        return report;
    }

    // Step 6: Download artifact + checksum via curl.
    let tmp_dir = match tempdir_for_update() {
        Ok(d) => d,
        Err(e) => {
            report.step_fail("Create temp directory", e);
            return report;
        }
    };

    // Without a resolved layout (offline bundle, or the API was unreachable)
    // fall back to the workflow's versioned tarball naming.
    let asset = resolved_asset.unwrap_or_else(|| ResolvedReleaseAsset {
        layout: ReleaseAssetLayout::VersionedArchive,
        asset_name: contract.asset_name_for_tag(&target.target_tag),
        checksum_name: contract.checksum_name_for_tag(&target.target_tag),
        checksum_is_manifest: false,
        is_archive: true,
    });
    let archive_name = asset.asset_name.clone();
    // The verifier reads a per-asset sidecar; a manifest is reduced to one below.
    let checksum_name = if asset.checksum_is_manifest {
        format!("{archive_name}.sha256")
    } else {
        asset.checksum_name.clone()
    };
    let archive_path = tmp_dir.join(&archive_name);
    let checksum_path = tmp_dir.join(&checksum_name);
    if let (Some(source_archive), Some(source_checksum)) = (
        target.bundle_archive_path.as_ref(),
        target.bundle_checksum_path.as_ref(),
    ) {
        if let Err(e) = std::fs::copy(source_archive, &archive_path) {
            report.step_fail("Load offline bundle artifact", e.to_string());
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return report;
        }
        report.step_ok(format!(
            "Loaded bundle artifact {}",
            source_archive.display()
        ));

        if let Err(e) = std::fs::copy(source_checksum, &checksum_path) {
            report.step_fail("Load offline bundle checksum", e.to_string());
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return report;
        }
        report.step_ok(format!(
            "Loaded bundle checksum {}",
            source_checksum.display()
        ));
    } else {
        let archive_url = contract.asset_url_for_tag_and_name(&target.target_tag, &archive_name);
        let checksum_url =
            contract.asset_url_for_tag_and_name(&target.target_tag, &asset.checksum_name);

        if let Err(e) = curl_download(&archive_url, &archive_path) {
            report.step_fail("Download artifact", e);
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return report;
        }
        report.step_ok(format!("Downloaded {archive_name}"));

        if asset.checksum_is_manifest {
            let manifest_path = tmp_dir.join(&asset.checksum_name);
            if let Err(e) = curl_download(&checksum_url, &manifest_path) {
                report.step_fail("Download checksum manifest", e);
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return report;
            }
            let manifest = match std::fs::read_to_string(&manifest_path) {
                Ok(text) => text,
                Err(e) => {
                    report.step_fail("Read checksum manifest", e.to_string());
                    let _ = std::fs::remove_dir_all(&tmp_dir);
                    return report;
                }
            };
            let Some(digest) = super::sha256_from_manifest(&manifest, &archive_name) else {
                report.step_fail(
                    "Locate checksum",
                    format!("{} has no entry for {archive_name}", asset.checksum_name),
                );
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return report;
            };
            if let Err(e) = std::fs::write(&checksum_path, format!("{digest}  {archive_name}\n")) {
                report.step_fail("Write checksum sidecar", e.to_string());
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return report;
            }
            report.step_ok(format!(
                "Downloaded {} and selected the {archive_name} entry",
                asset.checksum_name
            ));
        } else {
            if let Err(e) = curl_download(&checksum_url, &checksum_path) {
                report.step_fail("Download checksum", e);
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return report;
            }
            report.step_ok(format!("Downloaded {checksum_name}"));
        }
    }

    // A listed sidecar is a required part of the selected release, including
    // raw and legacy layouts. API failure is not evidence that it is absent:
    // probe the exact sidecar and accept only an authoritative 404 as absence.
    let signature_path = if opts.no_verify {
        None
    } else if matches!(target.source, TargetMetadataSource::OfflineBundle) {
        target.bundle_sigstore_path
    } else {
        match download_release_signature(
            &contract,
            &target.target_tag,
            &asset,
            online_signature,
            &tmp_dir,
        ) {
            Ok(Some(path)) => {
                report.step_ok(format!(
                    "Downloaded {}; signature verification is required",
                    asset.sigstore_bundle_name()
                ));
                Some(path)
            }
            Ok(None) => None,
            Err(error) => {
                report.step_fail("Download required signature", error);
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return report;
            }
        }
    };

    // Step 7: Verify integrity (shared code path with installer).
    let verification_mode = if opts.no_verify {
        VerificationMode::BypassNoVerify
    } else {
        VerificationMode::Enforce
    };

    let expected_checksum = match std::fs::read_to_string(&checksum_path) {
        Ok(s) => s,
        Err(e) => {
            report.step_fail("Read checksum file", e.to_string());
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return report;
        }
    };
    let (sigstore_policy, sigstore_probe) = if verification_mode == VerificationMode::Enforce {
        sigstore_policy_and_probe_for_bundle(&archive_path, signature_path.as_deref())
    } else {
        (SigstorePolicy::Disabled, None)
    };

    match verify_artifact_supply_chain(
        &archive_path,
        &expected_checksum,
        verification_mode,
        sigstore_policy,
        sigstore_probe,
    ) {
        Ok(outcome) => {
            if matches!(outcome.decision, IntegrityDecision::Allow) {
                report.step_ok("Integrity verification passed");
            } else {
                report.step_fail(
                    "Integrity verification",
                    format!("denied: {:?}", outcome.reason_codes),
                );
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return report;
            }
        }
        Err(e) => {
            report.step_fail("Integrity verification", e.to_string());
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return report;
        }
    }

    // Step 8: Backup current binary before replacement.
    if install_path.exists() {
        let store = BackupStore::open_default();
        match store.create(&install_path, &current) {
            Ok(snap) => {
                report.backup_id = Some(snap.id.clone());
                report.step_ok(format!("Backed up v{} as {}", current, snap.id));
            }
            Err(e) => {
                report.step_fail("Backup current binary", e);
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return report;
            }
        }
    }

    // Step 9: Extract and install with atomic rollback.
    let binary_trust_policy = if opts.no_verify {
        BinaryTrustPolicy::BypassNoVerify
    } else {
        BinaryTrustPolicy::Enforce
    };
    match extract_and_install(
        &archive_path,
        &install_path,
        binary_trust_policy,
        asset.is_archive,
    ) {
        Ok(()) => {
            report.step_ok(format!("Installed to {}", install_path.display()));
            report.applied = true;
            // A failed validation/install must not consume rollback history.
            // Retention applies only after the new executable is in place.
            if report.backup_id.is_some()
                && let Err(error) = BackupStore::open_default().prune(opts.max_backups)
            {
                report.follow_up.push(format!(
                    "Update installed, but backup retention failed: {error}; review the backup inventory."
                ));
            }
        }
        Err(e) => {
            report.step_fail("Install binary", e);
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return report;
        }
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
    report.success = true;
    report
}

// ---------------------------------------------------------------------------
// Formatting
// ---------------------------------------------------------------------------

/// Format update report for terminal output.
#[must_use]
pub fn format_update_report(report: &UpdateReport) -> String {
    let mut out = String::new();

    for step in &report.steps {
        let icon = if step.done && step.error.is_none() {
            "[ OK ]"
        } else if step.error.is_some() {
            "[FAIL]"
        } else {
            "[PLAN]"
        };
        let _ = writeln!(out, "  {icon} {}", step.description);
        if let Some(err) = &step.error {
            let _ = writeln!(out, "         {err}");
        }
    }

    let _ = writeln!(out);
    if report.check_only {
        if report.update_available {
            if let Some(target) = &report.target_version {
                let _ = writeln!(
                    out,
                    "Update available: v{} -> {target}",
                    report.current_version
                );
                if report.notices_enabled {
                    let _ = writeln!(out, "Run `sbh update` to apply.");
                }
            }
        } else {
            let _ = writeln!(out, "Already up to date (v{}).", report.current_version);
        }
    } else if report.applied {
        let _ = writeln!(out, "Update applied successfully.");
    } else if report.dry_run {
        let _ = writeln!(out, "Dry-run complete. No changes were made.");
    } else if !report.success {
        let _ = writeln!(out, "Update failed. See errors above.");
    }

    for action in &report.follow_up {
        let _ = writeln!(out, "  -> {action}");
    }

    out
}

/// Format backup inventory as a human-readable table.
#[must_use]
pub fn format_backup_list(inventory: &BackupInventory) -> String {
    let mut out = String::new();

    if inventory.backups.is_empty() {
        let _ = writeln!(out, "No backups found.");
        let _ = writeln!(out, "Backup directory: {}", inventory.backup_dir.display());
        return out;
    }

    let _ = writeln!(out, "{:<14} {:<10} {:>10}", "ID", "VERSION", "SIZE");
    let _ = writeln!(out, "{}", "-".repeat(38));

    for snap in &inventory.backups {
        let _ = writeln!(
            out,
            "{:<14} {:<10} {:>10}",
            snap.id,
            snap.version,
            format_size(snap.binary_size)
        );
    }

    let _ = writeln!(
        out,
        "\n{} backup(s) in {}",
        inventory.backups.len(),
        inventory.backup_dir.display()
    );
    out
}

/// Format a rollback result for terminal output.
#[must_use]
pub fn format_rollback_result(result: &RollbackResult) -> String {
    let mut out = String::new();
    if result.success {
        let _ = writeln!(
            out,
            "Rolled back to v{} (backup {}).",
            result.restored_version, result.snapshot_id
        );
        let _ = writeln!(out, "Restart the sbh service to use this version.");
    } else if let Some(err) = &result.error {
        let _ = writeln!(out, "Rollback failed: {err}");
    }
    out
}

/// Format a prune result for terminal output.
#[must_use]
pub fn format_prune_result(result: &PruneResult) -> String {
    let mut out = String::new();
    if result.removed == 0 {
        let _ = writeln!(out, "No backups needed pruning ({} total).", result.kept);
    } else {
        for id in &result.removed_ids {
            let _ = writeln!(out, "  Removed backup {id}");
        }
        let _ = writeln!(
            out,
            "Pruned {} backup(s). {} remaining.",
            result.removed, result.kept
        );
    }
    out
}

#[allow(clippy::cast_precision_loss)]
fn format_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

/// Resolve the default install directory.
pub fn default_install_dir(system: bool) -> PathBuf {
    if system {
        PathBuf::from("/usr/local/bin")
    } else {
        if let Ok(exe) = std::env::current_exe()
            && let Some(parent) = exe.parent()
        {
            return parent.to_path_buf();
        }
        std::env::var_os("HOME")
            .map_or_else(|| PathBuf::from("/usr/local/bin"), PathBuf::from)
            .join(".local/bin")
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn current_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetMetadataSource {
    Pinned,
    Cache,
    Network,
    OfflineBundle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TargetMetadata {
    target_tag: String,
    artifact_url: String,
    source: TargetMetadataSource,
    bundle_archive_path: Option<PathBuf>,
    bundle_checksum_path: Option<PathBuf>,
    bundle_sigstore_path: Option<PathBuf>,
}

/// Only a successful complete asset inventory proves a sidecar absent. A
/// failed inventory must be resolved by the download endpoint before install.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OnlineSignature {
    Absent,
    Published,
    Unknown,
}

fn download_release_signature(
    contract: &ReleaseArtifactContract,
    tag: &str,
    asset: &ResolvedReleaseAsset,
    availability: OnlineSignature,
    directory: &Path,
) -> std::result::Result<Option<PathBuf>, String> {
    // Only an incomplete inventory needs the endpoint to settle absence.
    // A published sidecar must still be retrieved successfully.
    let accept_not_found = match availability {
        OnlineSignature::Absent => return Ok(None),
        OnlineSignature::Published => false,
        OnlineSignature::Unknown => true,
    };
    let name = asset.sigstore_bundle_name();
    let path = directory.join(&name);
    let url = contract.asset_url_for_tag_and_name(tag, &name);
    let output = Command::new("curl")
        .args([
            "-sSL",
            "--connect-timeout",
            "10",
            "--max-time",
            "60",
            "-A",
            crate::core::HTTP_USER_AGENT,
            "--write-out",
            "%{http_code}",
            "-o",
        ])
        .arg(&path)
        .arg(&url)
        .output()
        .map_err(|error| format!("could not fetch signature {name}: {error}"))?;
    // A partial response, TLS failure, timeout, or unsupported protocol cannot
    // become checksum-only verification, even if curl printed an HTTP status.
    if !output.status.success() {
        return Err(format!(
            "signature download failed for {name} (status {}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim(),
        ));
    }
    let status = String::from_utf8_lossy(&output.stdout);
    match status.trim() {
        "200" => Ok(Some(path)),
        "404" if accept_not_found => Ok(None),
        code => Err(format!(
            "signature download failed for {name} (HTTP {code}); \
             a published or unverified signature cannot be silently skipped"
        )),
    }
}

fn resolve_target_metadata_with_cache<F>(
    contract: &ReleaseArtifactContract,
    pinned: Option<&str>,
    cache: &UpdateMetadataCache,
    refresh_cache: bool,
    now: SystemTime,
    mut fetch_latest_tag: F,
) -> std::result::Result<TargetMetadata, String>
where
    F: FnMut(&ReleaseArtifactContract) -> std::result::Result<String, String>,
{
    if let Some(version) = pinned {
        let tag = normalize_tag(version);
        return Ok(TargetMetadata {
            target_tag: tag.clone(),
            artifact_url: artifact_url_for_tag(contract, &tag),
            source: TargetMetadataSource::Pinned,
            bundle_archive_path: None,
            bundle_checksum_path: None,
            bundle_sigstore_path: None,
        });
    }

    if !refresh_cache && let Ok(Some(entry)) = cache.load_fresh(now) {
        return Ok(TargetMetadata {
            target_tag: entry.target_tag,
            artifact_url: entry.artifact_url,
            source: TargetMetadataSource::Cache,
            bundle_archive_path: None,
            bundle_checksum_path: None,
            bundle_sigstore_path: None,
        });
    }

    let target_tag = fetch_latest_tag(contract)?;
    let artifact_url = artifact_url_for_tag(contract, &target_tag);
    let cache_entry = CachedUpdateMetadata {
        target_tag: target_tag.clone(),
        artifact_url: artifact_url.clone(),
        fetched_at_unix_secs: unix_seconds(now),
    };
    let _ = cache.store(&cache_entry);

    Ok(TargetMetadata {
        target_tag,
        artifact_url,
        source: TargetMetadataSource::Network,
        bundle_archive_path: None,
        bundle_checksum_path: None,
        bundle_sigstore_path: None,
    })
}

fn artifact_url_for_tag(contract: &ReleaseArtifactContract, target_tag: &str) -> String {
    contract.asset_url_for_tag_and_name(target_tag, &contract.asset_name_for_tag(target_tag))
}

fn normalize_tag(version: &str) -> String {
    if version.starts_with('v') {
        version.to_string()
    } else {
        format!("v{version}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedReleaseTag {
    core: [u64; 3],
    prerelease: Option<String>,
}

fn parse_release_tag(tag: &str) -> Option<ParsedReleaseTag> {
    let without_prefix = tag.strip_prefix('v').unwrap_or(tag);
    let without_build = without_prefix
        .split_once('+')
        .map_or(without_prefix, |(version, _build)| version);
    let (core, prerelease) = without_build
        .split_once('-')
        .map_or((without_build, None), |(version, prerelease)| {
            (version, Some(prerelease.to_string()))
        });
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(ParsedReleaseTag {
        core: [major, minor, patch],
        prerelease,
    })
}

fn compare_release_tags(left: &str, right: &str) -> Option<Ordering> {
    let left = parse_release_tag(left)?;
    let right = parse_release_tag(right)?;
    let core = left.core.cmp(&right.core);
    if core != Ordering::Equal {
        return Some(core);
    }
    Some(match (&left.prerelease, &right.prerelease) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(left), Some(right)) => left.cmp(right),
    })
}

fn unix_seconds(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

fn resolve_target_tag(
    contract: &ReleaseArtifactContract,
    pinned: Option<&str>,
) -> std::result::Result<String, String> {
    if let Some(version) = pinned {
        return Ok(normalize_tag(version));
    }

    resolve_latest_release_tag(contract)
}

fn resolve_latest_release_tag(
    contract: &ReleaseArtifactContract,
) -> std::result::Result<String, String> {
    let api_url = format!(
        "{}/repos/{}/releases/latest",
        super::release_api_base(),
        contract.repository
    );

    let json = github_api_json(&api_url)?;

    json.get("tag_name")
        .and_then(|v| v.as_str())
        .map(normalize_tag)
        .ok_or_else(|| "no tag_name in GitHub API response".to_string())
}

/// Names of the assets published for `tag`, from the GitHub releases API.
///
/// Public so an opt-in network test can prove the contract resolves against
/// the live release layout.
pub fn fetch_release_asset_names(
    contract: &ReleaseArtifactContract,
    tag: &str,
) -> std::result::Result<Vec<String>, String> {
    let api_url = format!(
        "{}/repos/{}/releases/tags/{tag}",
        super::release_api_base(),
        contract.repository
    );
    let json = github_api_json(&api_url)?;
    let assets = json
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "no assets array in GitHub API response".to_string())?;
    assets
        .iter()
        .map(|asset| {
            asset
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| "release asset inventory contains an unnamed asset".to_string())
        })
        .collect()
}

fn github_api_json(api_url: &str) -> std::result::Result<serde_json::Value, String> {
    let output = Command::new("curl")
        .args([
            "-fsSL",
            "-A",
            crate::core::HTTP_USER_AGENT,
            "-H",
            "Accept: application/json",
            api_url,
        ])
        .output()
        .map_err(|e| format!("curl not found or failed: {e}"))?;

    if !output.status.success() {
        return Err(format!(
            "GitHub API request failed (status {})",
            output.status
        ));
    }

    let body = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&body).map_err(|e| format!("failed to parse API response: {e}"))
}

fn curl_download(url: &str, dest: &Path) -> std::result::Result<(), String> {
    let status = Command::new("curl")
        .args(["-fsSL", "-A", crate::core::HTTP_USER_AGENT, "-o"])
        .arg(dest)
        .arg(url)
        .status()
        .map_err(|e| format!("curl not found or failed: {e}"))?;

    if !status.success() {
        return Err(format!("download failed (status {status})"));
    }

    Ok(())
}

fn extract_and_install(
    archive_path: &Path,
    install_path: &Path,
    binary_trust_policy: BinaryTrustPolicy,
    is_archive: bool,
) -> std::result::Result<(), String> {
    let extract_dir = archive_path.with_extension("extract");
    std::fs::create_dir_all(&extract_dir)
        .map_err(|e| format!("failed to create extract dir: {e}"))?;

    let new_binary = if is_archive {
        // Use 'xf' for auto-detection of compression format (xz, gz, etc).
        let tar_status = Command::new("tar")
            .args(["xf"])
            .arg(archive_path)
            .arg("-C")
            .arg(&extract_dir)
            .status()
            .map_err(|e| format!("failed to run tar: {e}"))?;

        if !tar_status.success() {
            let _ = std::fs::remove_dir_all(&extract_dir);
            return Err("tar extraction failed".to_string());
        }

        let new_binary = extract_dir.join("sbh");
        if !new_binary.exists() {
            let _ = std::fs::remove_dir_all(&extract_dir);
            return Err("extracted archive does not contain sbh binary".to_string());
        }
        new_binary
    } else {
        // Raw-binary layout: the downloaded asset is the executable itself.
        archive_path.to_path_buf()
    };

    let result = binary_install::install_with_validation(&new_binary, install_path, |candidate| {
        // Never execute a candidate that has not passed the selected trust policy.
        verify_binary_trust(candidate, binary_trust_policy)
            .map_err(|error| format!("new binary failed trust verification: {error}"))?;
        verify_binary_execution(candidate)
            .map_err(|error| format!("new binary failed self-test: {error}"))
    });
    let _ = std::fs::remove_dir_all(&extract_dir);
    result
}

/// Verify a binary with the same trust policy used before an update swap.
///
/// Existing package-managed binaries must pass this check before the installer
/// registers them with a service manager. Non-macOS binaries have no additional
/// platform signature requirement here.
#[cfg_attr(
    not(target_os = "macos"),
    allow(
        clippy::unnecessary_wraps,
        reason = "the shared update flow needs a fallible trust check on macOS"
    )
)]
pub fn verify_binary_trust(
    path: &Path,
    policy: BinaryTrustPolicy,
) -> std::result::Result<(), String> {
    if matches!(policy, BinaryTrustPolicy::BypassNoVerify) {
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        verify_macos_binary_trust_with_runner(path, run_binary_trust_command)
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(any(target_os = "macos", test))]
fn verify_macos_binary_trust_with_runner<F>(
    path: &Path,
    mut run_command: F,
) -> std::result::Result<(), String>
where
    F: FnMut(&str, &[String]) -> std::io::Result<BinaryTrustCommandOutput>,
{
    let path_arg = path.display().to_string();
    let codesign_args = vec![
        "--verify".to_string(),
        "--strict".to_string(),
        "--verbose=2".to_string(),
        path_arg.clone(),
    ];
    let codesign = run_command("codesign", &codesign_args)
        .map_err(|error| format!("failed to run codesign: {error}"))?;
    if !codesign.success {
        return Err(format!(
            "codesign rejected {} before update: {}",
            path.display(),
            binary_trust_command_detail(&codesign)
        ));
    }

    let display_args = vec!["--display".to_string(), "--verbose=4".to_string(), path_arg];
    let display = run_command("codesign", &display_args)
        .map_err(|error| format!("failed to inspect codesign detail: {error}"))?;
    if !display.success {
        return Err(format!(
            "codesign detail inspection failed for {} before update: {}",
            path.display(),
            binary_trust_command_detail(&display)
        ));
    }

    let display_detail = binary_trust_command_detail(&display);
    if !display_detail.contains(MACOS_RELEASE_DEVELOPER_ID_AUTHORITY) {
        return Err(format!(
            "candidate {} was not signed by the expected Developer ID Application identity",
            path.display()
        ));
    }
    if !display_detail.contains(MACOS_RELEASE_TEAM_IDENTIFIER) {
        return Err(format!(
            "candidate {} was not signed by the expected Apple Developer team",
            path.display()
        ));
    }

    Ok(())
}

#[cfg(target_os = "macos")]
fn run_binary_trust_command(
    program: &str,
    args: &[String],
) -> std::io::Result<BinaryTrustCommandOutput> {
    if program != "codesign" {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let output = Command::new("/usr/bin/codesign").args(args).output()?;
    Ok(BinaryTrustCommandOutput {
        success: output.status.success(),
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

#[cfg(any(target_os = "macos", test))]
fn binary_trust_command_detail(output: &BinaryTrustCommandOutput) -> String {
    let status = output
        .code
        .map_or_else(|| "signal".to_string(), |code| format!("exit {code}"));
    let stdout = output.stdout.trim();
    let stderr = output.stderr.trim();

    match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => status,
        (false, true) => format!("{status}; stdout: {stdout}"),
        (true, false) => format!("{status}; stderr: {stderr}"),
        (false, false) => format!("{status}; stdout: {stdout}; stderr: {stderr}"),
    }
}

fn verify_binary_execution(path: &Path) -> std::result::Result<(), String> {
    execution_probe::verify(path, Duration::from_secs(30))
}

/// Check the sbh executable in this installation directory and return its
/// version line. This checks that the command works, not its signing identity.
pub fn installed_sbh_version(bin_dir: &Path) -> Result<String, String> {
    execution_probe::installed_version(bin_dir, Duration::from_secs(5))
}

fn tempdir_for_update() -> std::result::Result<PathBuf, String> {
    let base = std::env::temp_dir();
    let pid = std::process::id();

    for _attempt in 0..32 {
        let nonce = random::<u128>();
        let dir = base.join(format!("sbh_update-{pid}-{nonce:032x}"));
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(format!(
                    "failed to create temp update dir {}: {err}",
                    dir.display()
                ));
            }
        }
    }

    Err("failed to allocate unique temp update directory after 32 attempts".to_string())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    use super::super::{OfflineBundleArtifact, OfflineBundleManifest, RELEASE_REPOSITORY};

    fn test_store(name: &str) -> (BackupStore, PathBuf) {
        let base = std::env::temp_dir()
            .join("sbh_test_backups")
            .join(name)
            .join(format!(
                "{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        let store_dir = base.join("store");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&store_dir).unwrap();
        (BackupStore::open(store_dir), base)
    }

    fn create_fake_binary(dir: &Path) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join("sbh");
        std::fs::write(&path, b"fake-binary-content-for-testing").unwrap();
        path
    }

    fn test_contract() -> ReleaseArtifactContract {
        resolve_updater_artifact_contract(
            HostSpecifier {
                os: super::super::HostOs::Linux,
                arch: super::super::HostArch::X86_64,
                abi: super::super::HostAbi::Gnu,
            },
            ReleaseChannel::Stable,
            None,
        )
        .unwrap()
    }

    fn write_offline_bundle_manifest(
        root: &Path,
        contract: &ReleaseArtifactContract,
        release_tag: &str,
        archive_bytes: &[u8],
    ) -> PathBuf {
        write_offline_bundle_manifest_with_sigstore(
            root,
            contract,
            release_tag,
            archive_bytes,
            None,
        )
    }

    fn write_offline_bundle_manifest_with_sigstore(
        root: &Path,
        contract: &ReleaseArtifactContract,
        release_tag: &str,
        archive_bytes: &[u8],
        sigstore_bundle_contents: Option<&[u8]>,
    ) -> PathBuf {
        let release_tag = normalize_tag(release_tag);
        let archive_name = contract.asset_name_for_tag(&release_tag);
        let checksum_name = contract.checksum_name_for_tag(&release_tag);
        let sigstore_name = contract.sigstore_bundle_name_for_tag(&release_tag);
        let archive_path = root.join(&archive_name);
        std::fs::write(&archive_path, archive_bytes).unwrap();
        let checksum_hex = hex_lower(Sha256::digest(archive_bytes));
        std::fs::write(
            root.join(&checksum_name),
            format!("{checksum_hex}  {archive_name}\n"),
        )
        .unwrap();
        let sigstore_bundle = sigstore_bundle_contents.map(|contents| {
            std::fs::write(root.join(&sigstore_name), contents).unwrap();
            sigstore_name
        });

        let manifest = OfflineBundleManifest {
            version: "1".to_string(),
            repository: RELEASE_REPOSITORY.to_string(),
            release_tag,
            artifacts: vec![OfflineBundleArtifact {
                target: contract.target.triple.to_string(),
                archive: archive_name,
                checksum: checksum_name,
                sigstore_bundle,
            }],
        };
        let manifest_path = root.join("bundle-manifest.json");
        std::fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();
        manifest_path
    }

    #[test]
    fn tempdir_for_update_creates_unique_directories() {
        let one = tempdir_for_update().unwrap();
        let two = tempdir_for_update().unwrap();

        assert_ne!(one, two);
        assert!(one.exists());
        assert!(two.exists());

        let _ = std::fs::remove_dir_all(&one);
        let _ = std::fs::remove_dir_all(&two);
    }

    fn trust_output(
        success: bool,
        code: i32,
        stdout: &str,
        stderr: &str,
    ) -> BinaryTrustCommandOutput {
        BinaryTrustCommandOutput {
            success,
            code: Some(code),
            stdout: stdout.to_string(),
            stderr: stderr.to_string(),
        }
    }

    #[test]
    fn macos_binary_trust_verifier_checks_codesign_then_developer_id_detail() {
        let candidate = PathBuf::from("/tmp/sbh.new");
        let mut calls: Vec<(String, Vec<String>)> = Vec::new();

        verify_macos_binary_trust_with_runner(&candidate, |program, args| {
            calls.push((program.to_string(), args.to_vec()));
            if args.iter().any(|arg| arg == "--display") {
                Ok(trust_output(
                    true,
                    0,
                    "",
                    "Authority=Developer ID Application: Jeffrey Emanuel (AU8V2Z6NKY)\nTeamIdentifier=AU8V2Z6NKY",
                ))
            } else {
                Ok(trust_output(true, 0, "", "valid on disk"))
            }
        })
        .unwrap();

        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "codesign");
        assert_eq!(
            calls[0].1,
            vec![
                "--verify".to_string(),
                "--strict".to_string(),
                "--verbose=2".to_string(),
                "/tmp/sbh.new".to_string(),
            ]
        );
        assert_eq!(calls[1].0, "codesign");
        assert_eq!(
            calls[1].1,
            vec![
                "--display".to_string(),
                "--verbose=4".to_string(),
                "/tmp/sbh.new".to_string(),
            ]
        );
    }

    #[test]
    fn macos_binary_trust_verifier_stops_when_codesign_rejects_candidate() {
        let candidate = PathBuf::from("/tmp/sbh.new");
        let mut calls = 0usize;

        let error = verify_macos_binary_trust_with_runner(&candidate, |program, _args| {
            calls += 1;
            assert_eq!(program, "codesign");
            Ok(trust_output(
                false,
                1,
                "",
                "code object is not signed at all",
            ))
        })
        .unwrap_err();

        assert_eq!(calls, 1);
        assert!(error.contains("codesign rejected /tmp/sbh.new before update"));
        assert!(error.contains("code object is not signed at all"));
    }

    #[test]
    fn binary_trust_bypass_skips_platform_trust_checks() {
        verify_binary_trust(
            Path::new("/tmp/unsigned-sbh"),
            BinaryTrustPolicy::BypassNoVerify,
        )
        .unwrap();
    }

    #[test]
    fn macos_update_docs_cover_pre_swap_trust_checks() {
        let doc = include_str!("../../docs/macos.md");

        for required in [
            "Self-Update Verification",
            "before the atomic replacement step",
            "sbh --version",
            "codesign --verify --strict --verbose=2 <candidate>",
            "codesign --display --verbose=4 <candidate>",
            "Developer ID Application: Jeffrey Emanuel (AU8V2Z6NKY)",
            "Rename the verified candidate into place atomically",
            "sbh update --no-verify",
            "bypasses checksum, Sigstore, and Developer ID checks",
        ] {
            assert!(
                doc.contains(required),
                "macOS guide must document self-update trust check fragment: {required}"
            );
        }
    }

    #[test]
    fn current_version_is_not_empty() {
        assert!(
            !current_version().is_empty(),
            "current_version() must report the crate version"
        );
    }

    #[test]
    fn default_install_dir_system() {
        assert_eq!(default_install_dir(true), PathBuf::from("/usr/local/bin"));
    }

    #[test]
    fn default_install_dir_user_resolves() {
        assert!(!default_install_dir(false).to_string_lossy().is_empty());
    }

    #[test]
    fn report_step_tracking() {
        let mut r = UpdateReport::new("0.1.0", false, false, true);
        r.step_ok("Step 1");
        r.step_fail("Step 2", "error");
        r.step_plan("Step 3");
        assert_eq!(r.steps.len(), 3);
        assert!(r.steps[0].done);
        assert!(r.steps[1].error.is_some());
        assert!(!r.steps[2].done && r.steps[2].error.is_none());
    }

    #[test]
    fn format_check_only_up_to_date() {
        let mut r = UpdateReport::new("0.1.0", true, false, true);
        r.update_available = false;
        r.success = true;
        assert!(format_update_report(&r).contains("up to date"));
    }

    #[test]
    fn format_check_only_update_available() {
        let mut r = UpdateReport::new("0.1.0", true, false, true);
        r.update_available = true;
        r.target_version = Some("v0.2.0".to_string());
        r.success = true;
        let out = format_update_report(&r);
        assert!(out.contains("Update available"));
        assert!(out.contains("v0.2.0"));
        assert!(out.contains("Run `sbh update` to apply."));
    }

    #[test]
    fn format_check_only_update_available_notice_suppressed() {
        let mut r = UpdateReport::new("0.1.0", true, false, false);
        r.update_available = true;
        r.target_version = Some("v0.2.0".to_string());
        r.success = true;
        let out = format_update_report(&r);
        assert!(out.contains("Update available"));
        assert!(!out.contains("Run `sbh update` to apply."));
    }

    #[test]
    fn format_applied() {
        let mut r = UpdateReport::new("0.1.0", false, false, true);
        r.applied = true;
        r.success = true;
        assert!(format_update_report(&r).contains("applied successfully"));
    }

    #[test]
    fn format_dry_run() {
        let mut r = UpdateReport::new("0.1.0", false, true, true);
        r.success = true;
        r.step_plan("Would download artifact");
        let out = format_update_report(&r);
        assert!(out.contains("Dry-run"));
        assert!(out.contains("[PLAN]"));
    }

    #[test]
    fn format_follow_up() {
        let mut r = UpdateReport::new("0.1.0", false, false, true);
        r.applied = true;
        r.success = true;
        r.follow_up.push("Restart the service".to_string());
        assert!(format_update_report(&r).contains("Restart the service"));
    }

    #[test]
    fn record_service_restart_failure_formats_and_serializes() {
        let mut r = UpdateReport::new("0.1.0", false, false, true);
        r.record_service_restart(UpdateServiceRestart::failed(
            "launchd",
            "user",
            "launchctl kickstart failed",
        ));

        assert_eq!(
            r.service_restart.as_ref().map(|restart| &restart.status),
            Some(&UpdateServiceRestartStatus::Failed)
        );
        let out = format_update_report(&r);
        assert!(out.contains("[FAIL] Restart launchd service (user scope)"));
        assert!(out.contains("launchctl kickstart failed"));

        let value = serde_json::to_value(&r).expect("report should serialize");
        assert_eq!(value["service_restart"]["status"], "failed");
        assert_eq!(
            value["service_restart"]["error"],
            "launchctl kickstart failed"
        );
    }

    #[test]
    fn pinned_version_resolved_directly() {
        let contract = resolve_updater_artifact_contract(
            HostSpecifier {
                os: super::super::HostOs::Linux,
                arch: super::super::HostArch::X86_64,
                abi: super::super::HostAbi::Gnu,
            },
            ReleaseChannel::Stable,
            Some("0.2.0"),
        )
        .unwrap();
        assert_eq!(
            resolve_target_tag(&contract, Some("0.2.0")).unwrap(),
            "v0.2.0"
        );
    }

    #[test]
    fn pinned_version_with_v_prefix() {
        let contract = resolve_updater_artifact_contract(
            HostSpecifier {
                os: super::super::HostOs::Linux,
                arch: super::super::HostArch::X86_64,
                abi: super::super::HostAbi::Gnu,
            },
            ReleaseChannel::Stable,
            Some("v0.3.0"),
        )
        .unwrap();
        assert_eq!(
            resolve_target_tag(&contract, Some("v0.3.0")).unwrap(),
            "v0.3.0"
        );
    }

    #[test]
    fn release_tag_comparison_orders_stable_versions() {
        assert_eq!(
            compare_release_tags("v0.4.7", "v0.4.6"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_release_tags("0.4.6", "v0.4.7"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_release_tags("v1.2.3", "1.2.3"),
            Some(Ordering::Equal)
        );
        assert_eq!(
            compare_release_tags("v1.2.3", "v1.2.3-rc.1"),
            Some(Ordering::Greater)
        );
        assert_eq!(compare_release_tags("nightly", "v1.2.3"), None);
    }

    #[test]
    fn target_metadata_uses_cache_when_refresh_disabled() {
        let cache_dir = tempfile::tempdir().unwrap();
        let cache = UpdateMetadataCache::new(
            cache_dir.path().join("update-metadata.json"),
            Duration::from_mins(5),
        );
        let now = UNIX_EPOCH + Duration::from_secs(2_000);
        let cached = CachedUpdateMetadata {
            target_tag: "v0.9.0".to_string(),
            artifact_url: "https://example.invalid/v0.9.0/sbh.tar.xz".to_string(),
            fetched_at_unix_secs: 1_900,
        };
        cache.store(&cached).unwrap();

        let mut fetch_calls = 0usize;
        let metadata =
            resolve_target_metadata_with_cache(&test_contract(), None, &cache, false, now, |_| {
                fetch_calls += 1;
                Ok("v9.9.9".to_string())
            })
            .unwrap();

        assert_eq!(metadata.source, TargetMetadataSource::Cache);
        assert_eq!(metadata.target_tag, "v0.9.0");
        assert_eq!(
            metadata.artifact_url,
            "https://example.invalid/v0.9.0/sbh.tar.xz"
        );
        assert_eq!(fetch_calls, 0);
    }

    #[test]
    fn target_metadata_refresh_bypasses_cache_and_writes_new_entry() {
        let contract = test_contract();
        let cache_dir = tempfile::tempdir().unwrap();
        let cache = UpdateMetadataCache::new(
            cache_dir.path().join("update-metadata.json"),
            Duration::from_mins(5),
        );
        let now = UNIX_EPOCH + Duration::from_secs(5_000);
        cache
            .store(&CachedUpdateMetadata {
                target_tag: "v0.1.0".to_string(),
                artifact_url: "https://example.invalid/old.tar.xz".to_string(),
                fetched_at_unix_secs: 4_900,
            })
            .unwrap();

        let mut fetch_calls = 0usize;
        let metadata =
            resolve_target_metadata_with_cache(&contract, None, &cache, true, now, |_| {
                fetch_calls += 1;
                Ok("v1.2.3".to_string())
            })
            .unwrap();

        assert_eq!(metadata.source, TargetMetadataSource::Network);
        assert_eq!(metadata.target_tag, "v1.2.3");
        assert_eq!(
            metadata.artifact_url,
            artifact_url_for_tag(&contract, "v1.2.3")
        );
        assert_eq!(fetch_calls, 1);

        let cached = cache
            .load_fresh(now)
            .unwrap()
            .expect("fresh cache expected");
        assert_eq!(cached.target_tag, "v1.2.3");
        assert_eq!(
            cached.artifact_url,
            artifact_url_for_tag(&contract, "v1.2.3")
        );
    }

    #[test]
    fn run_update_sequence_cached_older_latest_does_not_offer_downgrade() {
        let tmp = tempfile::tempdir().unwrap();
        let contract = test_contract();
        let cache_path = tmp.path().join("update-cache.json");
        let cache = UpdateMetadataCache::new(cache_path.clone(), Duration::from_mins(5));
        let old_tag = "v0.0.0";
        cache
            .store(&CachedUpdateMetadata {
                target_tag: old_tag.to_string(),
                artifact_url: artifact_url_for_tag(&contract, old_tag),
                fetched_at_unix_secs: unix_seconds(SystemTime::now()),
            })
            .unwrap();

        let opts = UpdateOptions {
            check_only: true,
            pinned_version: None,
            force: false,
            install_dir: default_install_dir(false),
            no_verify: false,
            dry_run: false,
            max_backups: 5,
            metadata_cache_file: cache_path,
            metadata_cache_ttl: Duration::from_mins(5),
            refresh_cache: false,
            notices_enabled: true,
            offline_bundle_manifest: None,
        };

        let report = run_update_sequence(&opts);
        assert!(
            report.success,
            "older cached latest should succeed: {report:?}"
        );
        assert!(
            !report.update_available,
            "older cached latest must not be offered as an update: {report:?}"
        );
        assert_eq!(report.target_version, Some(old_tag.to_string()));
        assert!(
            report
                .steps
                .iter()
                .any(|step| step.description.contains("no downgrade needed")),
            "report should explain that implicit downgrades are suppressed: {report:?}"
        );
    }

    #[test]
    fn run_update_sequence_pinned_older_version_is_explicit_downgrade() {
        let tmp = tempfile::tempdir().unwrap();
        let old_tag = "v0.0.0";
        let opts = UpdateOptions {
            check_only: true,
            pinned_version: Some(old_tag.to_string()),
            force: false,
            install_dir: default_install_dir(false),
            no_verify: false,
            dry_run: false,
            max_backups: 5,
            metadata_cache_file: tmp.path().join("update-cache.json"),
            metadata_cache_ttl: Duration::from_mins(5),
            refresh_cache: false,
            notices_enabled: true,
            offline_bundle_manifest: None,
        };

        let report = run_update_sequence(&opts);
        assert!(report.success, "pinned older version should be accepted");
        assert!(
            report.update_available,
            "explicit pinned older version should remain operator-directed"
        );
        assert_eq!(report.target_version, Some(old_tag.to_string()));
        assert!(
            report
                .steps
                .iter()
                .any(|step| step.description.contains("Pinned downgrade selected")),
            "report should distinguish explicit downgrade from ordinary update: {report:?}"
        );
    }

    #[test]
    fn run_update_sequence_check_only_uses_offline_bundle() {
        let tmp = tempfile::tempdir().unwrap();
        let host = HostSpecifier::detect().unwrap();
        let contract =
            resolve_updater_artifact_contract(host, ReleaseChannel::Stable, Some("9.9.9")).unwrap();
        let manifest_path = write_offline_bundle_manifest(
            tmp.path(),
            &contract,
            "9.9.9",
            b"offline-update-archive",
        );

        let opts = UpdateOptions {
            check_only: true,
            pinned_version: None,
            force: false,
            install_dir: default_install_dir(false),
            no_verify: false,
            dry_run: false,
            max_backups: 5,
            metadata_cache_file: tmp.path().join("update-cache.json"),
            metadata_cache_ttl: Duration::from_mins(1),
            refresh_cache: false,
            notices_enabled: true,
            offline_bundle_manifest: Some(manifest_path),
        };

        let report = run_update_sequence(&opts);
        assert!(
            report.success,
            "offline check-only should succeed: {report:?}"
        );
        assert!(
            report.update_available,
            "bundle target should be newer than current"
        );
        assert!(
            report.steps.iter().any(|step| step
                .description
                .contains("Resolved offline bundle artifact")),
            "report should show offline bundle contract resolution"
        );
        assert!(
            report.steps.iter().any(|step| step
                .description
                .contains("Loaded update metadata from offline bundle")),
            "report should indicate offline metadata source"
        );
    }

    #[test]
    fn run_update_sequence_offline_bundle_requires_sigstore_when_present() {
        let tmp = tempfile::tempdir().unwrap();
        let host = HostSpecifier::detect().unwrap();
        let contract =
            resolve_updater_artifact_contract(host, ReleaseChannel::Stable, Some("9.9.9")).unwrap();
        let manifest_path = write_offline_bundle_manifest_with_sigstore(
            tmp.path(),
            &contract,
            "9.9.9",
            b"offline-update-archive",
            Some(b"{\"invalid\":true}\n"),
        );

        let opts = UpdateOptions {
            check_only: false,
            pinned_version: None,
            force: true,
            install_dir: tmp.path().join("bin"),
            no_verify: false,
            dry_run: false,
            max_backups: 5,
            metadata_cache_file: tmp.path().join("update-cache.json"),
            metadata_cache_ttl: Duration::from_mins(1),
            refresh_cache: false,
            notices_enabled: true,
            offline_bundle_manifest: Some(manifest_path),
        };

        let report = run_update_sequence(&opts);
        assert!(
            !report.success,
            "offline update should fail when required sigstore verification fails: {report:?}"
        );
        assert!(
            report
                .steps
                .iter()
                .any(|step| step.description.contains("Integrity verification")
                    && step
                        .error
                        .as_deref()
                        .is_some_and(|err| err.contains("sigstore_required_"))),
            "report should include required sigstore integrity denial"
        );
    }

    #[test]
    fn run_update_sequence_no_verify_skips_sigstore_probe_for_offline_bundle() {
        let tmp = tempfile::tempdir().unwrap();
        let host = HostSpecifier::detect().unwrap();
        let contract =
            resolve_updater_artifact_contract(host, ReleaseChannel::Stable, Some("9.9.9")).unwrap();
        let manifest_path = write_offline_bundle_manifest_with_sigstore(
            tmp.path(),
            &contract,
            "9.9.9",
            b"offline-update-archive",
            Some(b"{\"invalid\":true}\n"),
        );

        let opts = UpdateOptions {
            check_only: false,
            pinned_version: None,
            force: true,
            install_dir: tmp.path().join("bin"),
            no_verify: true,
            dry_run: false,
            max_backups: 5,
            metadata_cache_file: tmp.path().join("update-cache.json"),
            metadata_cache_ttl: Duration::from_mins(1),
            refresh_cache: false,
            notices_enabled: true,
            offline_bundle_manifest: Some(manifest_path),
        };

        let report = run_update_sequence(&opts);
        assert!(
            report
                .steps
                .iter()
                .any(|step| step.description == "Integrity verification passed"),
            "--no-verify should bypass sigstore/checksum enforcement"
        );
        assert!(
            !report
                .steps
                .iter()
                .filter_map(|step| step.error.as_deref())
                .any(|err| err.contains("sigstore_required_")),
            "--no-verify path should not surface required sigstore failures"
        );
    }

    #[test]
    fn run_update_sequence_offline_bundle_rejects_pinned_tag_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let host = HostSpecifier::detect().unwrap();
        let contract =
            resolve_updater_artifact_contract(host, ReleaseChannel::Stable, Some("9.9.9")).unwrap();
        let manifest_path = write_offline_bundle_manifest(
            tmp.path(),
            &contract,
            "9.9.9",
            b"offline-update-archive",
        );

        let opts = UpdateOptions {
            check_only: true,
            pinned_version: Some("1.0.0".to_string()),
            force: false,
            install_dir: default_install_dir(false),
            no_verify: false,
            dry_run: false,
            max_backups: 5,
            metadata_cache_file: tmp.path().join("update-cache.json"),
            metadata_cache_ttl: Duration::from_mins(1),
            refresh_cache: false,
            notices_enabled: true,
            offline_bundle_manifest: Some(manifest_path),
        };

        let report = run_update_sequence(&opts);
        assert!(
            !report.success,
            "mismatched pinned version should fail in offline bundle mode"
        );
        assert!(
            report
                .steps
                .iter()
                .any(|step| step.description.contains("Resolve target version")
                    && step
                        .error
                        .as_deref()
                        .is_some_and(|err| err.contains("offline bundle tag mismatch"))),
            "report should include offline bundle pin mismatch diagnostic"
        );
    }

    #[test]
    fn run_update_sequence_offline_bundle_dry_run_ignores_refresh_and_suppresses_notices() {
        let tmp = tempfile::tempdir().unwrap();
        let host = HostSpecifier::detect().unwrap();
        let contract =
            resolve_updater_artifact_contract(host, ReleaseChannel::Stable, Some("9.9.9")).unwrap();
        let manifest_path = write_offline_bundle_manifest(
            tmp.path(),
            &contract,
            "9.9.9",
            b"offline-update-archive",
        );

        let opts = UpdateOptions {
            check_only: false,
            pinned_version: None,
            force: false,
            install_dir: default_install_dir(false),
            no_verify: false,
            dry_run: true,
            max_backups: 5,
            metadata_cache_file: tmp.path().join("update-cache.json"),
            metadata_cache_ttl: Duration::from_mins(1),
            refresh_cache: true,
            notices_enabled: false,
            offline_bundle_manifest: Some(manifest_path),
        };

        let report = run_update_sequence(&opts);
        assert!(report.success, "offline dry-run should succeed: {report:?}");
        assert!(report.update_available);
        assert!(report.follow_up.is_empty(), "notices should be suppressed");
        assert!(report.steps.iter().any(|step| {
            step.description
                .contains("Ignored --refresh-cache in offline bundle mode")
        }));
        assert!(report.steps.iter().any(|step| {
            step.description
                .contains("Would use offline bundle artifact")
        }));
        assert!(!report.steps.iter().any(|step| {
            step.description
                .contains("Fetched update metadata from network")
        }));
        assert!(!report.steps.iter().any(|step| {
            step.description
                .contains("Refreshed update metadata from network")
        }));
    }

    #[test]
    fn run_update_sequence_check_only_offline_bundle_same_version_is_up_to_date() {
        let tmp = tempfile::tempdir().unwrap();
        let host = HostSpecifier::detect().unwrap();
        let current = current_version();
        let contract =
            resolve_updater_artifact_contract(host, ReleaseChannel::Stable, Some(&current))
                .unwrap();
        let manifest_path = write_offline_bundle_manifest(
            tmp.path(),
            &contract,
            &current,
            b"offline-update-archive",
        );

        let opts = UpdateOptions {
            check_only: true,
            pinned_version: None,
            force: false,
            install_dir: default_install_dir(false),
            no_verify: false,
            dry_run: false,
            max_backups: 5,
            metadata_cache_file: tmp.path().join("update-cache.json"),
            metadata_cache_ttl: Duration::from_mins(1),
            refresh_cache: false,
            notices_enabled: true,
            offline_bundle_manifest: Some(manifest_path),
        };

        let report = run_update_sequence(&opts);
        assert!(
            report.success,
            "same-version offline check-only should succeed: {report:?}"
        );
        assert!(!report.update_available);
        assert_eq!(report.target_version, Some(format!("v{current}")));
        assert!(
            report
                .steps
                .iter()
                .any(|step| step.description.contains("no update needed"))
        );
    }

    // -----------------------------------------------------------------------
    // BackupStore tests
    // -----------------------------------------------------------------------

    #[test]
    fn backup_create_and_list() {
        let (store, dir) = test_store("create_list");
        let bin = create_fake_binary(&dir.join("install"));

        let snap = store.create(&bin, "0.1.0").unwrap();
        assert_eq!(snap.version, "0.1.0");
        assert!(snap.binary_size > 0);
        assert!(snap.path.exists());

        let entries = store.list();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, snap.id);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_list_empty() {
        let (store, dir) = test_store("list_empty");
        assert!(store.list().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_list_sorted_newest_first() {
        let (store, dir) = test_store("sorted");
        let bin = create_fake_binary(&dir.join("install"));

        for (id, ver) in [("1000", "0.1.0"), ("3000", "0.3.0"), ("2000", "0.2.0")] {
            let ed = store.dir().join(id);
            std::fs::create_dir_all(&ed).unwrap();
            std::fs::copy(&bin, ed.join("sbh")).unwrap();
            std::fs::write(
                ed.join("backup.json"),
                serde_json::to_string(&serde_json::json!({
                    "version": ver,
                    "timestamp": id.parse::<u64>().unwrap(),
                    "binary_size": 31
                }))
                .unwrap(),
            )
            .unwrap();
        }

        let entries = store.list();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].id, "3000");
        assert_eq!(entries[1].id, "2000");
        assert_eq!(entries[2].id, "1000");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_rollback_latest() {
        let (store, dir) = test_store("rollback_latest");
        let bin = create_fake_binary(&dir.join("install"));

        store.create(&bin, "0.1.0").unwrap();
        std::fs::write(&bin, b"updated-binary").unwrap();

        let result = store.rollback(&bin, None).unwrap();
        assert!(result.success);
        assert_eq!(result.restored_version, "0.1.0");
        assert_eq!(
            std::fs::read(&bin).unwrap(),
            b"fake-binary-content-for-testing"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_rollback_by_id() {
        let (store, dir) = test_store("rollback_by_id");
        let bin = create_fake_binary(&dir.join("install"));

        for (id, ver, content) in [
            ("1000", "0.1.0", &b"old-ver"[..]),
            ("2000", "0.2.0", &b"new-ver"[..]),
        ] {
            let ed = store.dir().join(id);
            std::fs::create_dir_all(&ed).unwrap();
            std::fs::write(ed.join("sbh"), content).unwrap();
            let sha256 = hex_lower(Sha256::digest(content));
            std::fs::write(
                ed.join("backup.json"),
                format!(
                    r#"{{"version":"{}","timestamp":{},"binary_size":{},"sha256":"{}"}}"#,
                    ver,
                    id,
                    content.len(),
                    sha256
                ),
            )
            .unwrap();
        }

        let result = store.rollback(&bin, Some("1000")).unwrap();
        assert!(result.success);
        assert_eq!(result.restored_version, "0.1.0");
        assert_eq!(std::fs::read(&bin).unwrap(), b"old-ver");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_rollback_no_backups() {
        let (store, dir) = test_store("rollback_none");
        let err = store
            .rollback(&dir.join("install/sbh"), Some("9999"))
            .unwrap_err();
        assert!(err.contains("no backups"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_prune_keeps_n_most_recent() {
        let (store, dir) = test_store("prune");
        let bin = create_fake_binary(&dir.join("install"));

        for id in ["1000", "2000", "3000", "4000", "5000"] {
            let ed = store.dir().join(id);
            std::fs::create_dir_all(&ed).unwrap();
            std::fs::copy(&bin, ed.join("sbh")).unwrap();
            std::fs::write(
                ed.join("backup.json"),
                serde_json::to_string(&serde_json::json!({
                    "version": format!("0.{id}.0"),
                    "timestamp": id.parse::<u64>().unwrap(),
                    "binary_size": 31
                }))
                .unwrap(),
            )
            .unwrap();
        }

        let result = store.prune(2).unwrap();
        assert_eq!(result.kept, 2);
        assert_eq!(result.removed, 3);

        let remaining = store.list();
        assert_eq!(remaining.len(), 2);
        assert_eq!(remaining[0].id, "5000");
        assert_eq!(remaining[1].id, "4000");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_prune_noop_when_under_limit() {
        let (store, dir) = test_store("prune_noop");
        let bin = create_fake_binary(&dir.join("install"));
        store.create(&bin, "0.1.0").unwrap();

        let result = store.prune(5).unwrap();
        assert_eq!(result.removed, 0);
        assert_eq!(store.list().len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_inventory() {
        let (store, dir) = test_store("inventory");
        let bin = create_fake_binary(&dir.join("install"));
        store.create(&bin, "0.1.0").unwrap();

        let inv = store.inventory();
        assert_eq!(inv.backups.len(), 1);
        assert_eq!(inv.backup_dir, *store.dir());

        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------------
    // Formatting tests
    // -----------------------------------------------------------------------

    #[test]
    fn fmt_backup_list_empty() {
        let inv = BackupInventory {
            backups: vec![],
            backup_dir: PathBuf::from("/tmp/t"),
        };
        assert!(format_backup_list(&inv).contains("No backups found"));
    }

    #[test]
    fn fmt_backup_list_with_entries() {
        let inv = BackupInventory {
            backups: vec![
                BackupSnapshot {
                    id: "2000".into(),
                    version: "0.2.0".into(),
                    timestamp: 2000,
                    binary_size: 5 * 1024 * 1024,
                    path: "/tmp/b/2000/sbh".into(),
                },
                BackupSnapshot {
                    id: "1000".into(),
                    version: "0.1.0".into(),
                    timestamp: 1000,
                    binary_size: 512 * 1024,
                    path: "/tmp/b/1000/sbh".into(),
                },
            ],
            backup_dir: "/tmp/b".into(),
        };
        let out = format_backup_list(&inv);
        assert!(out.contains("0.2.0"));
        assert!(out.contains("0.1.0"));
        assert!(out.contains("2 backup(s)"));
        assert!(out.contains("5.0 MiB"));
    }

    #[test]
    fn fmt_rollback_success() {
        let r = RollbackResult {
            success: true,
            snapshot_id: "1000".into(),
            restored_version: "0.1.0".into(),
            install_path: "/usr/local/bin/sbh".into(),
            error: None,
        };
        let out = format_rollback_result(&r);
        assert!(out.contains("Rolled back to v0.1.0"));
        assert!(out.contains("Restart"));
    }

    #[test]
    fn fmt_prune_with_removals() {
        let r = PruneResult {
            kept: 2,
            removed: 3,
            removed_ids: vec!["1".into(), "2".into(), "3".into()],
        };
        let out = format_prune_result(&r);
        assert!(out.contains("Pruned 3"));
        assert!(out.contains("2 remaining"));
    }

    #[test]
    fn fmt_prune_noop() {
        let r = PruneResult {
            kept: 2,
            removed: 0,
            removed_ids: vec![],
        };
        assert!(format_prune_result(&r).contains("No backups needed pruning"));
    }

    #[test]
    fn fmt_size_values() {
        assert_eq!(format_size(500), "500 B");
        assert_eq!(format_size(1536), "1.5 KiB");
        assert_eq!(format_size(5 * 1024 * 1024), "5.0 MiB");
    }
}
