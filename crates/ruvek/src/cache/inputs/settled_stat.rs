// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Settled-stat fast-path metadata for local revalidation.
//!
//! `stat` metadata is strictly a local accelerator and never enters a portable
//! cache identity. A file written recently (within the 3-second settle margin),
//! on a different boot, or with any changed device/inode/size/mode/mtime/ctime
//! is always re-hashed by content.

use std::fs::Metadata;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

const SETTLE_MARGIN_SECONDS: u64 = 3;

/// Modification or status-change timestamp with nanosecond precision.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp {
    secs: u64,
    nanos: u32,
}

impl Timestamp {
    /// Creates a timestamp from whole seconds and sub-second nanoseconds since
    /// the Unix epoch.
    #[must_use]
    pub const fn new(secs: u64, nanos: u32) -> Self {
        Self { secs, nanos }
    }

    /// Whole seconds since the Unix epoch.
    #[must_use]
    pub const fn secs(self) -> u64 {
        self.secs
    }

    /// Nanoseconds past `secs`.
    #[must_use]
    pub const fn nanos(self) -> u32 {
        self.nanos
    }
}

/// Local filesystem metadata compared by the settled-stat fast path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileStat {
    device: u64,
    inode: u64,
    size: u64,
    mtime: Timestamp,
    ctime: Timestamp,
    mode: u32,
}

impl FileStat {
    /// Filesystem device number, or zero where unavailable.
    #[must_use]
    pub const fn device(&self) -> u64 {
        self.device
    }

    /// Inode number, or zero where unavailable.
    #[must_use]
    pub const fn inode(&self) -> u64 {
        self.inode
    }

    /// File length in bytes.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Last modification time.
    #[must_use]
    pub const fn mtime(&self) -> Timestamp {
        self.mtime
    }

    /// Last status change time (zero where the platform has none).
    #[must_use]
    pub const fn ctime(&self) -> Timestamp {
        self.ctime
    }

    /// Permission bits (`mode & 0o7777` on Unix, `1` for read-only elsewhere).
    #[must_use]
    pub const fn mode(&self) -> u32 {
        self.mode
    }

    /// Later of modification and status-change timestamps.
    #[must_use]
    pub fn newest(&self) -> Timestamp {
        self.mtime.max(self.ctime)
    }
}

/// Whether a recorded content digest can be reused on the local fast path when
/// [`FileStat`] matches exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settle {
    /// Both `mtime` and `ctime` cleared the scan safety margin on the given
    /// host boot identifier.
    Settled(u128),
    /// Validation must re-hash the file content.
    Unsettled,
}

impl Settle {
    /// Boot identifier if settled.
    #[must_use]
    pub const fn boot(self) -> Option<u128> {
        match self {
            Self::Settled(boot) => Some(boot),
            Self::Unsettled => None,
        }
    }

    /// Whether this settle state can be trusted on the current host boot.
    #[must_use]
    pub fn can_reuse(self) -> bool {
        self.boot().is_some_and(|boot| boot_id() == Some(boot))
    }
}

/// Scan clock snapshot used to classify files as settled or unsettled.
#[derive(Clone, Copy, Debug)]
pub struct Scan {
    cutoff: Timestamp,
    boot: Option<u128>,
}

impl Scan {
    /// Creates a scan using the current wall clock and host boot identifier.
    #[must_use]
    pub fn now() -> Self {
        Self::new(timestamp(SystemTime::now()))
    }

    /// Creates a scan anchored at `sampled` with the host's boot identifier.
    #[must_use]
    pub fn new(sampled: Timestamp) -> Self {
        Self::with_boot(sampled, boot_id())
    }

    pub(crate) fn with_boot(sampled: Timestamp, boot: Option<u128>) -> Self {
        let cutoff = sampled
            .secs
            .checked_sub(SETTLE_MARGIN_SECONDS)
            .map_or_else(Timestamp::default, |secs| Timestamp { secs, ..sampled });
        Self { cutoff, boot }
    }

    /// Classifies `stat` as settled only if both `mtime` and `ctime` strictly
    /// predate the safety margin on a known host boot.
    #[must_use]
    pub fn settle(&self, stat: FileStat) -> Settle {
        if let Some(boot) = self.boot
            && older(stat.mtime, self.cutoff)
            && older(stat.ctime, self.cutoff)
        {
            Settle::Settled(boot)
        } else {
            Settle::Unsettled
        }
    }
}

fn older(stamp: Timestamp, cutoff: Timestamp) -> bool {
    if stamp == Timestamp::default() {
        return false;
    }
    if stamp.nanos == 0 {
        return stamp.secs < cutoff.secs;
    }
    stamp < cutoff
}

pub(crate) fn stat_of(meta: &Metadata) -> FileStat {
    let (device, inode) = identity(meta);
    FileStat {
        device,
        inode,
        size: meta.len(),
        mtime: meta
            .modified()
            .map_or_else(|_| Timestamp::default(), timestamp),
        ctime: change_time(meta),
        mode: mode_of(meta),
    }
}

fn timestamp(time: SystemTime) -> Timestamp {
    time.duration_since(UNIX_EPOCH).map_or_else(
        |_| Timestamp::default(),
        |since| Timestamp {
            secs: since.as_secs(),
            nanos: since.subsec_nanos(),
        },
    )
}

#[cfg(unix)]
fn change_time(meta: &Metadata) -> Timestamp {
    use std::os::unix::fs::MetadataExt;

    Timestamp {
        secs: u64::try_from(meta.ctime()).unwrap_or(0),
        nanos: u32::try_from(meta.ctime_nsec()).unwrap_or(0),
    }
}

#[cfg(not(unix))]
fn change_time(_meta: &Metadata) -> Timestamp {
    Timestamp::default()
}

#[cfg(unix)]
pub(crate) fn mode_of(meta: &Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;

    meta.mode() & 0o7777
}

#[cfg(not(unix))]
pub(crate) fn mode_of(meta: &Metadata) -> u32 {
    u32::from(meta.permissions().readonly())
}

#[cfg(unix)]
fn identity(meta: &Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;

    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn identity(_meta: &Metadata) -> (u64, u64) {
    (0, 0)
}

static BOOT: OnceLock<Option<u128>> = OnceLock::new();

pub(crate) fn boot_id() -> Option<u128> {
    *BOOT.get_or_init(read_boot_id)
}

#[cfg(target_os = "linux")]
fn read_boot_id() -> Option<u128> {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    parse_boot_id(&id)
}

#[cfg(target_os = "macos")]
fn read_boot_id() -> Option<u128> {
    use std::process::Command;

    let output = Command::new("/usr/sbin/sysctl")
        .args(["-n", "kern.bootsessionuuid"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_boot_id(std::str::from_utf8(&output.stdout).ok()?)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn read_boot_id() -> Option<u128> {
    None
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn parse_boot_id(id: &str) -> Option<u128> {
    let id = id.trim();
    if !id.split('-').map(str::len).eq([8, 4, 4, 4, 12]) {
        return None;
    }
    id.chars()
        .filter(|&ch| ch != '-')
        .try_fold(0_u128, |acc, ch| {
            Some((acc << 4) | u128::from(ch.to_digit(16)?))
        })
        .filter(|&id| id != 0)
}

#[cfg(test)]
mod tests {
    use super::{FileStat, Scan, Settle, Timestamp};

    #[test]
    fn stamp_within_safety_margin_is_unsettled() {
        let scan = Scan::with_boot(Timestamp::new(13, 1), Some(1));
        let old = Timestamp::new(9, 0);
        let recent = Timestamp::new(11, 1);
        let stat = FileStat {
            mtime: old,
            ctime: old,
            ..FileStat::default()
        };
        assert_eq!(scan.settle(stat), Settle::Settled(1));
        assert_eq!(
            scan.settle(FileStat {
                mtime: recent,
                ..stat
            }),
            Settle::Unsettled
        );
        assert_eq!(
            scan.settle(FileStat {
                ctime: recent,
                ..stat
            }),
            Settle::Unsettled
        );
    }

    #[test]
    fn both_timestamps_must_predate_cutoff() {
        let precise = Timestamp::new(10, 1);
        let coarse = Timestamp::new(10, 0);
        let prior_second = Timestamp::new(9, 0);
        let later = Timestamp::new(10, 2);
        let scan = |cutoff, boot| Scan { cutoff, boot };
        let stat = |mtime, ctime| FileStat {
            mtime,
            ctime,
            ..FileStat::default()
        };
        assert_eq!(
            scan(later, Some(1)).settle(stat(precise, precise)),
            Settle::Settled(1)
        );
        assert_eq!(
            scan(precise, Some(1)).settle(stat(precise, prior_second)),
            Settle::Unsettled
        );
        assert_eq!(
            scan(precise, Some(1)).settle(stat(prior_second, precise)),
            Settle::Unsettled
        );
        assert_eq!(
            scan(precise, Some(1)).settle(stat(prior_second, coarse)),
            Settle::Unsettled
        );
        assert_eq!(
            scan(precise, Some(1)).settle(stat(prior_second, prior_second)),
            Settle::Settled(1)
        );
        assert_eq!(
            scan(precise, None).settle(stat(prior_second, prior_second)),
            Settle::Unsettled
        );
        assert_eq!(
            scan(precise, Some(1)).settle(stat(prior_second, Timestamp::default())),
            Settle::Unsettled
        );
    }
}
