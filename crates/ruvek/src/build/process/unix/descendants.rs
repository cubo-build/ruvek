// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Unix descendant discovery and signaling for supervised process trees.

use std::collections::{HashMap, HashSet};
#[cfg(not(target_os = "linux"))]
use std::os::unix::process::CommandExt as _;
#[cfg(not(target_os = "linux"))]
use std::process::Command;

use super::{Pid, Signal, kill_group, kill_pid, process_alive};

#[cfg(any(target_os = "linux", test))]
mod procfs;
#[cfg(target_os = "linux")]
use procfs::process_table;

#[derive(Default)]
pub(super) struct Descendants {
    members: HashSet<Member>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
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
    pub(super) fn capture(leader: Pid) -> Self {
        let mut descendants = Self::default();
        descendants.extend(leader);
        descendants
    }

    pub(super) fn extend(&mut self, leader: Pid) {
        self.extend_from(leader, process_table());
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

    pub(super) fn send(&self, signal: Signal) {
        if self.members.is_empty() {
            return;
        }
        let owned: HashSet<_> = self
            .members
            .iter()
            .filter_map(|member| (member.pid == member.group).then_some(member.group))
            .collect();
        let mut groups = HashSet::new();
        for (_, member) in process_table().filter(|(_, member)| self.members.contains(member)) {
            if owned.contains(&member.group) {
                groups.insert(member.group);
            } else {
                let _ = kill_pid(member.pid, signal);
            }
        }
        for group in groups {
            let _ = kill_group(group, signal);
        }
    }

    pub(super) fn alive_count(&self, leader: Pid) -> usize {
        let mut alive = HashSet::new();
        for (_, member) in process_table() {
            if member.pid == leader {
                continue;
            }
            if (self.members.contains(&member) || member.group == leader)
                && process_alive(member.pid)
            {
                alive.insert(member.pid);
            }
        }
        alive.len()
    }
}

#[cfg(not(target_os = "linux"))]
fn process_table() -> impl Iterator<Item = (Pid, Member)> {
    let listing = Command::new("/bin/ps")
        .args([
            "-A", "-o", "pid=", "-o", "ppid=", "-o", "pgid=", "-o", "lstart=",
        ])
        .env("LC_ALL", "C")
        .process_group(0)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .unwrap_or_default();
    listing
        .lines()
        .filter_map(process_row)
        .collect::<Vec<_>>()
        .into_iter()
}

#[cfg(any(not(target_os = "linux"), test))]
fn process_row(line: &str) -> Option<(Pid, Member)> {
    let mut columns = line.split_whitespace();
    let pid = columns.next()?.parse().ok().filter(|pid| *pid > 1)?;
    let parent = columns.next()?.parse().ok()?;
    let group = columns.next()?.parse().ok().filter(|pid| *pid > 1)?;
    let started = columns.collect::<Vec<_>>();
    if started.is_empty() {
        return None;
    }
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
    ))
}

#[cfg(test)]
mod tests {
    use super::{Descendants, Member, StartTime, process_row};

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
