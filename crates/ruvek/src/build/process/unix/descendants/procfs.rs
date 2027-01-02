// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Linux `/proc` process table reader for descendant discovery.

use std::fs;
use std::io;
use std::path::Path;

use super::{Member, Pid, TableError};

const ESRCH: i32 = 3;

#[cfg(target_os = "linux")]
pub(super) fn process_table() -> Result<Vec<(Pid, Member)>, TableError> {
    let self_pid = Pid::try_from(std::process::id())
        .ok()
        .filter(|pid| *pid > 0);
    scan_proc_dir(Path::new("/proc"), self_pid)
}

#[cfg(target_os = "linux")]
pub(super) fn process_start_time(pid: Pid) -> Option<super::StartTime> {
    if pid <= 1 {
        return None;
    }
    let stat = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let (_, member) = parse_stat_entry(pid, &String::from_utf8_lossy(&stat)).ok()??;
    Some(member.started)
}

fn scan_proc_dir(
    proc_root: &Path,
    expected_self_pid: Option<Pid>,
) -> Result<Vec<(Pid, Member)>, TableError> {
    let entries = fs::read_dir(proc_root).map_err(|_| TableError)?;
    let mut rows = Vec::new();
    let mut saw_self = expected_self_pid.is_none();

    for entry_result in entries {
        let entry = match entry_result {
            Ok(entry) => entry,
            Err(error) if is_concurrent_exit(&error) => continue,
            Err(_) => return Err(TableError),
        };
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let pid: Pid = name.parse().map_err(|_| TableError)?;
        let stat = match fs::read(entry.path().join("stat")) {
            Ok(stat) => stat,
            Err(error) if is_concurrent_exit(&error) => continue,
            Err(_) => return Err(TableError),
        };
        let parsed = parse_stat_entry(pid, &String::from_utf8_lossy(&stat))?;
        if expected_self_pid == Some(pid) {
            saw_self = true;
        }
        if let Some(row) = parsed {
            rows.push(row);
        }
    }

    if !saw_self {
        return Err(TableError);
    }
    Ok(rows)
}

fn is_concurrent_exit(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(ESRCH)
}

fn parse_stat_entry(pid: Pid, stat: &str) -> Result<Option<(Pid, Member)>, TableError> {
    let (_, fields) = stat.rsplit_once(") ").ok_or(TableError)?;
    let mut fields = fields.split_whitespace().skip(1);
    let parent: Pid = fields
        .next()
        .ok_or(TableError)?
        .parse()
        .map_err(|_| TableError)?;
    let group: Pid = fields
        .next()
        .ok_or(TableError)?
        .parse()
        .map_err(|_| TableError)?;
    let started_raw = fields.nth(16).ok_or(TableError)?;
    #[cfg(target_os = "linux")]
    let started = started_raw.parse().map_err(|_| TableError)?;
    #[cfg(not(target_os = "linux"))]
    let started = {
        let _: u64 = started_raw.parse().map_err(|_| TableError)?;
        started_raw.to_owned()
    };

    if pid <= 1 || group <= 1 {
        return Ok(None);
    }
    Ok(Some((
        parent,
        Member {
            pid,
            group,
            started,
        },
    )))
}

#[cfg(test)]
fn process_stat(pid: Pid, stat: &str) -> Option<(Pid, Member)> {
    parse_stat_entry(pid, stat).ok().flatten()
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{parse_stat_entry, process_stat, scan_proc_dir};

    struct TempProcDir(PathBuf);

    impl TempProcDir {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let base = env::temp_dir();
            loop {
                let path = base.join(format!(
                    "ruvek-procfs-test-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("create temp proc dir: {error}"),
                }
            }
        }
    }

    impl Drop for TempProcDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sample_stat(pid: i32, ppid: i32, pgid: i32, start: u64) -> String {
        format!("{pid} (cmd) S {ppid} {pgid} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1 0 {start} 0 0")
    }

    #[test]
    fn linux_stat_uses_the_last_parenthesis_before_the_fields() {
        let stat = concat!(
            "42 (a b) R 1 ) (\n) S 10 42",
            " 0 0 0 0 0 0 0 0",
            " 0 0 0 0 0 0 0 0",
            " 98765 0 0"
        );
        let (parent, member) = process_stat(42, stat).unwrap();
        assert_eq!(parent, 10);
        assert_eq!(member.pid, 42);
        assert_eq!(member.group, 42);
        #[cfg(target_os = "linux")]
        assert_eq!(member.started, 98_765);
        #[cfg(not(target_os = "linux"))]
        assert_eq!(member.started, "98765");
    }

    #[test]
    fn distinguishes_proven_absence_concurrent_exit_and_enumeration_errors() {
        let temp = TempProcDir::new();

        // Missing proc root fails closed.
        assert!(scan_proc_dir(&temp.0.join("missing"), Some(50)).is_err());

        // Unmounted/empty proc directory missing expected self PID fails closed.
        assert!(scan_proc_dir(&temp.0, Some(50)).is_err());

        // Populate init (pid 1), kernel thread (pgid 0), self (pid 50, even with pgid 1),
        // non-numeric proc entries, and a concurrently exited PID directory without `stat`.
        fs::create_dir(temp.0.join("self")).unwrap();
        fs::create_dir(temp.0.join("1")).unwrap();
        fs::write(temp.0.join("1/stat"), sample_stat(1, 0, 1, 10)).unwrap();
        fs::create_dir(temp.0.join("2")).unwrap();
        fs::write(temp.0.join("2/stat"), sample_stat(2, 0, 0, 10)).unwrap();
        fs::create_dir(temp.0.join("50")).unwrap();
        fs::write(temp.0.join("50/stat"), sample_stat(50, 1, 1, 200)).unwrap();
        fs::create_dir(temp.0.join("999")).unwrap(); // No `stat` -> NotFound (concurrent exit)

        let rows = scan_proc_dir(&temp.0, Some(50)).unwrap();
        assert!(rows.is_empty());

        // Add a live descendant entry and confirm discovery.
        fs::create_dir(temp.0.join("120")).unwrap();
        fs::write(temp.0.join("120/stat"), sample_stat(120, 100, 100, 300)).unwrap();
        let rows = scan_proc_dir(&temp.0, Some(50)).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, 100);
        assert_eq!(rows[0].1.pid, 120);

        // Non-NotFound read error on a numeric PID `stat` entry fails closed.
        fs::create_dir_all(temp.0.join("444/stat")).unwrap();
        assert!(scan_proc_dir(&temp.0, Some(50)).is_err());
        fs::remove_dir_all(temp.0.join("444")).unwrap();

        // Malformed `stat` payload fails closed.
        assert!(parse_stat_entry(77, "77 (broken").is_err());
        fs::create_dir(temp.0.join("77")).unwrap();
        fs::write(temp.0.join("77/stat"), "77 (broken) S nope").unwrap();
        assert!(scan_proc_dir(&temp.0, Some(50)).is_err());
    }
}
