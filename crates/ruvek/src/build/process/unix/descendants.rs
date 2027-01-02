// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Unix descendant discovery and signaling for supervised process trees.

use std::collections::{HashMap, HashSet};
#[cfg(any(not(target_os = "linux"), test))]
use std::os::unix::process::CommandExt as _;
#[cfg(any(not(target_os = "linux"), test))]
use std::path::Path;
#[cfg(any(not(target_os = "linux"), test))]
use std::process::Command;

use super::{Pid, Signal, kill_group, kill_pid, process_alive};

#[cfg(any(target_os = "linux", test))]
mod procfs;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TableError;

#[derive(Default)]
pub(super) struct Descendants {
    members: HashSet<Member>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct Member {
    pub(super) pid: Pid,
    pub(super) group: Pid,
    pub(super) started: StartTime,
}

#[cfg(target_os = "linux")]
pub(super) type StartTime = u64;
#[cfg(not(target_os = "linux"))]
pub(super) type StartTime = String;

impl Descendants {
    pub(super) fn capture_with<F>(leader: Pid, mut table_fn: F) -> Result<Self, TableError>
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        let mut descendants = Self::default();
        descendants.extend_with(leader, &mut table_fn)?;
        Ok(descendants)
    }

    pub(super) fn extend_with<F>(&mut self, leader: Pid, mut table_fn: F) -> Result<(), TableError>
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        let table = table_fn()?;
        self.extend_from(leader, table);
        Ok(())
    }

    fn extend_from(&mut self, leader: Pid, table: impl IntoIterator<Item = (Pid, Member)>) {
        let mut children: HashMap<Pid, Vec<Member>> = HashMap::new();
        let mut pending = vec![leader];
        for (parent, member) in table {
            if self.members.contains(&member) || (member.group == leader && member.pid != leader) {
                pending.push(member.pid);
                if member.pid != leader {
                    self.members.insert(member.clone());
                }
            }
            children.entry(parent).or_default().push(member);
        }
        while let Some(parent) = pending.pop() {
            for child in children.remove(&parent).into_iter().flatten() {
                pending.push(child.pid);
                self.members.insert(child);
            }
        }
    }

    pub(super) fn send_with<F>(&self, signal: Signal, mut table_fn: F) -> Result<(), TableError>
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        if self.members.is_empty() {
            return Ok(());
        }
        let table = table_fn()?;
        let owned: HashSet<_> = self
            .members
            .iter()
            .filter_map(|member| (member.pid == member.group).then_some(member.group))
            .collect();
        let mut groups = HashSet::new();
        for (_, member) in table
            .into_iter()
            .filter(|(_, member)| self.members.contains(member))
        {
            if owned.contains(&member.group) {
                groups.insert(member.group);
            } else {
                let _ = kill_pid(member.pid, signal);
            }
        }
        for group in groups {
            let _ = kill_group(group, signal);
        }
        Ok(())
    }

    pub(super) fn alive_count_with<F>(
        &self,
        leader: Pid,
        mut table_fn: F,
    ) -> Result<usize, TableError>
    where
        F: FnMut() -> Result<Vec<(Pid, Member)>, TableError>,
    {
        let table = table_fn()?;
        let mut alive = HashSet::new();
        for (_, member) in table {
            if member.pid == leader {
                continue;
            }
            if (self.members.contains(&member) || member.group == leader)
                && process_alive(member.pid)
            {
                alive.insert(member.pid);
            }
        }
        Ok(alive.len())
    }
}

#[cfg(target_os = "linux")]
pub(super) fn process_table() -> Result<Vec<(Pid, Member)>, TableError> {
    procfs::process_table()
}

#[cfg(not(target_os = "linux"))]
pub(super) fn process_table() -> Result<Vec<(Pid, Member)>, TableError> {
    let self_pid = Pid::try_from(std::process::id())
        .ok()
        .filter(|pid| *pid > 0);
    run_ps_table(Path::new("/bin/ps"), self_pid)
}

#[cfg(any(not(target_os = "linux"), test))]
fn run_ps_table(
    ps_program: &Path,
    expected_self_pid: Option<Pid>,
) -> Result<Vec<(Pid, Member)>, TableError> {
    let output = Command::new(ps_program)
        .args([
            "-A", "-o", "pid=", "-o", "ppid=", "-o", "pgid=", "-o", "lstart=",
        ])
        .env("LC_ALL", "C")
        .process_group(0)
        .output()
        .map_err(|_| TableError)?;
    if !output.status.success() {
        return Err(TableError);
    }
    let listing = String::from_utf8(output.stdout).map_err(|_| TableError)?;
    parse_ps_output(&listing, expected_self_pid)
}

#[cfg(any(not(target_os = "linux"), test))]
fn parse_ps_output(
    listing: &str,
    expected_self_pid: Option<Pid>,
) -> Result<Vec<(Pid, Member)>, TableError> {
    let mut rows = Vec::new();
    let mut saw_self = expected_self_pid.is_none();

    for line in listing.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (pid, row) = parse_ps_line(line)?;
        if expected_self_pid == Some(pid) {
            saw_self = true;
        }
        if let Some(entry) = row {
            rows.push(entry);
        }
    }

    if !saw_self {
        return Err(TableError);
    }
    Ok(rows)
}

#[cfg(any(not(target_os = "linux"), test))]
fn parse_ps_line(line: &str) -> Result<(Pid, Option<(Pid, Member)>), TableError> {
    let mut columns = line.split_whitespace();
    let pid: Pid = columns
        .next()
        .ok_or(TableError)?
        .parse()
        .map_err(|_| TableError)?;
    let parent: Pid = columns
        .next()
        .ok_or(TableError)?
        .parse()
        .map_err(|_| TableError)?;
    let group: Pid = columns
        .next()
        .ok_or(TableError)?
        .parse()
        .map_err(|_| TableError)?;
    let started = columns.collect::<Vec<_>>();
    if started.is_empty() {
        return Err(TableError);
    }
    if pid <= 1 || group <= 1 {
        return Ok((pid, None));
    }
    Ok((
        pid,
        Some((
            parent,
            Member {
                pid,
                group,
                #[cfg(target_os = "linux")]
                started: u64::try_from(started.join(" ").len()).unwrap_or(u64::MAX),
                #[cfg(not(target_os = "linux"))]
                started: started.join(" "),
            },
        )),
    ))
}

#[cfg(test)]
fn process_row(line: &str) -> Option<(Pid, Member)> {
    parse_ps_line(line).ok().and_then(|(_, row)| row)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        Descendants, Member, StartTime, TableError, parse_ps_output, process_row, run_ps_table,
    };

    fn sample_start() -> StartTime {
        #[cfg(target_os = "linux")]
        {
            100_u64
        }
        #[cfg(not(target_os = "linux"))]
        {
            "Thu Jan 1 12:00:00 2027".to_owned()
        }
    }

    #[test]
    fn parses_bsd_ps_row_with_full_lstart() {
        let row = "  420   100   100 Thu Jan  1 12:00:00 2027";
        let (parent, member) = process_row(row).unwrap();
        assert_eq!(parent, 100);
        assert_eq!(member.pid, 420);
        assert_eq!(member.group, 100);
    }

    #[test]
    fn rejects_init_or_missing_start_time_rows() {
        assert!(process_row("1 0 1 Thu Jan 1 12:00:00 2027").is_none());
        assert!(process_row("42 10 1 Thu Jan 1 12:00:00 2027").is_none());
        assert!(process_row("42 10 42").is_none());
    }

    #[test]
    fn ps_enumeration_distinguishes_empty_or_malformed_output_from_system_rows() {
        assert_eq!(
            run_ps_table(Path::new("/nonexistent/ruvek-ps-binary"), Some(50)),
            Err(TableError)
        );
        assert_eq!(parse_ps_output("", Some(50)), Err(TableError));
        assert_eq!(
            parse_ps_output("1 0 1 Thu Jan 1 12:00:00 2027\n", Some(50)),
            Err(TableError)
        );
        assert_eq!(
            parse_ps_output("50 1 nope Thu Jan 1 12:00:00 2027\n", Some(50)),
            Err(TableError)
        );

        let clean_listing = concat!(
            "  1   0   1 Thu Jan  1 12:00:00 2027\n",
            " 50   1   1 Thu Jan  1 12:00:01 2027\n",
            "420 100 100 Thu Jan  1 12:00:02 2027\n",
        );
        let rows = parse_ps_output(clean_listing, Some(50)).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, 100);
        assert_eq!(rows[0].1.pid, 420);
    }

    #[test]
    fn extends_transitive_descendants_and_group_members() {
        let table = vec![
            (
                100,
                Member {
                    pid: 101,
                    group: 100,
                    started: sample_start(),
                },
            ),
            (
                101,
                Member {
                    pid: 102,
                    group: 101,
                    started: sample_start(),
                },
            ),
            (
                1,
                Member {
                    pid: 103,
                    group: 100,
                    started: sample_start(),
                },
            ),
            (
                1,
                Member {
                    pid: 999,
                    group: 999,
                    started: sample_start(),
                },
            ),
        ];

        let mut descendants = Descendants::default();
        descendants.extend_from(100, table);
        let pids: Vec<i32> = descendants.members.iter().map(|m| m.pid).collect();
        assert!(pids.contains(&101));
        assert!(pids.contains(&102));
        assert!(pids.contains(&103));
        assert!(!pids.contains(&999));
    }
}
